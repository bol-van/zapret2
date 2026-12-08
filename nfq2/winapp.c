#include "winapp.h"

#if defined(__CYGWIN__) || defined(_WIN32)

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "nthacks.h"
#include "windivert/windivert.h"
#define HASH_NONFATAL_OOM 1
#define HASH_FUNCTION HASH_BER
#include "uthash.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <wchar.h>
#include <limits.h>

extern int DLOG_ERR(const char *format, ...);
extern uint32_t w_win32_error;
extern bool is_identifier(const char *p);

#define WINAPP_PATH_MAX 4096

struct winapp_string
{
	char *name;
	UT_hash_handle hh;
};

struct winapp_applist
{
	char *name;
	struct winapp_string *items;
	UT_hash_handle hh;
};

struct winapp_flow_key
{
	UINT8 ipv6;
	UINT8 protocol;
	UINT32 local_addr[4];
	UINT32 remote_addr[4];
	UINT16 local_port;
	UINT16 remote_port;
};

struct winapp_flow
{
	struct winapp_flow_key key;
	UINT64 endpoint_id;
	const char *process_name;	// points into process_names and lives until winapp_cleanup()
	UT_hash_handle hh;
};

static struct winapp_applist *applists;
static struct winapp_string *process_names;
static struct winapp_flow *flows;
static CRITICAL_SECTION flow_lock;
static bool flow_lock_ready;
static HANDLE flow_handle;
static HANDLE flow_thread;
static HANDLE flow_io_event;
static HANDLE flow_stop_event;
static OVERLAPPED flow_ovl;
static bool flow_table_full_logged;
static bool hash_oom;
static PFN_NsiGetAllParameters pNsiGetAllParameters;
static HMODULE nsi_module;
static bool nsi_module_owned;

static const NPI_MODULEID NPI_MS_TCP_MODULEID = {
	sizeof(NPI_MODULEID), MIT_GUID,
	{ {0xEB004A03, 0x9B1A, 0x11D4, {0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xBC}} }
};
static const NPI_MODULEID NPI_MS_UDP_MODULEID = {
	sizeof(NPI_MODULEID), MIT_GUID,
	{ {0xEB004A02, 0x9B1A, 0x11D4, {0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xBC}} }
};

struct nsi_tcp_conn_key {
	SOCKADDR_INET local;
	SOCKADDR_INET remote;
};

struct nsi_udp_endpoint_key {
	SOCKADDR_INET local;
};

static void winapp_hash_oom(void *item)
{
	(void)item;
	hash_oom = true;
}

#undef uthash_nonfatal_oom
#define uthash_nonfatal_oom(item) winapp_hash_oom(item)

static void trim(char *s)
{
	size_t n = strlen(s);
	while (n && isspace((unsigned char)s[n-1])) s[--n] = 0;
	char *p = s;
	while (*p && isspace((unsigned char)*p)) p++;
	if (p != s) memmove(s, p, strlen(p) + 1);
}

static char *process_name_from_wide(const wchar_t *path)
{
	const wchar_t *base = path, *p;
	wchar_t *lower;
	char *utf8;
	int n;

	for (p = path; *p; p++)
		if (*p == L'\\' || *p == L'/') base = p + 1;
	if (!*base) return NULL;

	lower = malloc((wcslen(base) + 1) * sizeof(*lower));
	if (!lower) return NULL;
	wcscpy(lower, base);
	CharLowerBuffW(lower, (DWORD)wcslen(lower));
	n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, lower, -1, NULL, 0, NULL, NULL);
	if (!n || !(utf8 = malloc((size_t)n)))
	{
		free(lower);
		return NULL;
	}
	if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, lower, -1, utf8, n, NULL, NULL))
	{
		free(lower);
		free(utf8);
		return NULL;
	}
	free(lower);
	return utf8;
}

static char *normalize_process_name(const char *input)
{
	wchar_t wide[WINAPP_PATH_MAX];
	if (!input || !*input || !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
		input, -1, wide, WINAPP_PATH_MAX)) return NULL;
	return process_name_from_wide(wide);
}

static struct winapp_applist *applist_get_or_add(const char *name)
{
	struct winapp_applist *list;
	HASH_FIND_STR(applists, name, list);
	if (list) return list;
	if (!(list = calloc(1, sizeof(*list))) || !(list->name = strdup(name)))
	{
		free(list);
		return NULL;
	}
	hash_oom = false;
	HASH_ADD_STR(applists, name, list);
	if (hash_oom)
	{
		free(list->name);
		free(list);
		return NULL;
	}
	return list;
}

static const char *intern_process_name(const char *name)
{
	struct winapp_string *item;
	HASH_FIND_STR(process_names, name, item);
	if (item) return item->name;
	if (!(item = calloc(1, sizeof(*item))) || !(item->name = strdup(name)))
	{
		free(item);
		return NULL;
	}
	hash_oom = false;
	HASH_ADD_STR(process_names, name, item);
	if (hash_oom)
	{
		free(item->name);
		free(item);
		return NULL;
	}
	return item->name;
}

static bool applist_add_process(struct winapp_applist *list, const char *input)
{
	struct winapp_string *item = NULL;
	char *normalized = normalize_process_name(input);
	const char *interned;
	if (!normalized) return false;
	HASH_FIND_STR(list->items, normalized, item);
	if (item)
	{
		free(normalized);
		return true;
	}
	interned = intern_process_name(normalized);
	free(normalized);
	if (!interned || !(item = calloc(1, sizeof(*item))) || !(item->name = strdup(interned)))
	{
		free(item);
		return false;
	}
	hash_oom = false;
	HASH_ADD_STR(list->items, name, item);
	if (hash_oom)
	{
		free(item->name);
		free(item);
		return false;
	}
	return true;
}

static bool applist_load_file(struct winapp_applist *list, const char *filename)
{
	FILE *f = fopen(filename, "r");
	char line[WINAPP_PATH_MAX];
	bool first_line = true, ok = true;
	if (!f) return false;
	while (fgets(line, sizeof(line), f))
	{
		if (!strchr(line, '\n') && !feof(f))
		{
			DLOG_ERR("process name is too long in applist '%s'\n", filename);
			ok = false;
			break;
		}
		if (first_line && strlen(line) >= 3 && (unsigned char)line[0] == 0xEF &&
			(unsigned char)line[1] == 0xBB && (unsigned char)line[2] == 0xBF)
			memmove(line, line + 3, strlen(line + 3) + 1);
		first_line = false;
		trim(line);
		if (!*line || *line == '#') continue;
		if (!applist_add_process(list, line))
		{
			DLOG_ERR("invalid process name in applist '%s': %s\n", filename, line);
			ok = false;
			break;
		}
	}
	if (ferror(f)) ok = false;
	fclose(f);
	return ok;
}

bool winapp_add_applist(const char *spec)
{
	char *copy, *sep, *p;
	struct winapp_applist *list;
	bool ok = true;
	if (!spec || !(copy = strdup(spec))) return false;
	sep = strchr(copy, ':');
	if (!sep || sep == copy || !sep[1])
	{
		free(copy);
		return false;
	}
	*sep++ = 0;
	trim(copy);
	if (!is_identifier(copy) || !(list = applist_get_or_add(copy)))
	{
		free(copy);
		return false;
	}
	if (*sep == '@')
		ok = sep[1] && applist_load_file(list, sep + 1);
	else
	{
		p = sep;
		while (p)
		{
			char *end = strchr(p, ',');
			if (end) *end = 0;
			trim(p);
			if (!*p || !applist_add_process(list, p))
			{
				ok = false;
				break;
			}
			p = end ? end + 1 : NULL;
		}
	}
	free(copy);
	return ok;
}

bool winapp_applist_exists(const char *name)
{
	struct winapp_applist *list;
	if (!name) return false;
	HASH_FIND_STR(applists, name, list);
	return list != NULL && list->items != NULL;
}

bool winapp_process_in_list(const char *list_name, const char *process_name)
{
	struct winapp_applist *list;
	struct winapp_string *item;
	if (!list_name || !process_name) return false;
	HASH_FIND_STR(applists, list_name, list);
	if (!list) return false;
	HASH_FIND_STR(list->items, process_name, item);
	return item != NULL;
}

static char *process_name_for_pid(UINT32 pid)
{
	SYSTEM_PROCESS_ID_INFORMATION info;
	wchar_t stack_buf[512];
	wchar_t *dyn_buf = NULL;
	wchar_t *buf = stack_buf;
	NTSTATUS status;
	char *name = NULL;

	if (!pid) return NULL;

	memset(&info, 0, sizeof(info));
	info.ProcessId = (HANDLE)(ULONG_PTR)pid;
	info.ImageName.Length = 0;
	info.ImageName.MaximumLength = sizeof(stack_buf) - sizeof(wchar_t);
	info.ImageName.Buffer = stack_buf;

	status = NtQuerySystemInformation(SystemProcessIdInformation, &info, sizeof(info), NULL);
	if (status == STATUS_INFO_LENGTH_MISMATCH && info.ImageName.MaximumLength)
	{
		size_t alloc_bytes = (size_t)info.ImageName.MaximumLength + sizeof(wchar_t);
		dyn_buf = malloc(alloc_bytes);
		if (!dyn_buf) return NULL;
		buf = dyn_buf;
		info.ImageName.Length = 0;
		info.ImageName.Buffer = dyn_buf;
		status = NtQuerySystemInformation(SystemProcessIdInformation, &info, sizeof(info), NULL);
	}
	if (NT_SUCCESS(status) && info.ImageName.Buffer == buf &&
		info.ImageName.Length > 0 && info.ImageName.Length <= info.ImageName.MaximumLength &&
		(info.ImageName.Length % sizeof(wchar_t)) == 0)
	{
		buf[info.ImageName.Length / sizeof(wchar_t)] = 0;
		name = process_name_from_wide(buf);
	}
	free(dyn_buf);
	return name;
}

static void flow_key_from_event(struct winapp_flow_key *key, const WINDIVERT_ADDRESS *addr)
{
	memset(key, 0, sizeof(*key));
	key->ipv6 = addr->IPv6;
	key->protocol = addr->Flow.Protocol;
	memcpy(key->local_addr, addr->Flow.LocalAddr, sizeof(key->local_addr));
	memcpy(key->remote_addr, addr->Flow.RemoteAddr, sizeof(key->remote_addr));
	key->local_port = addr->Flow.LocalPort;
	key->remote_port = addr->Flow.RemotePort;
}

static bool receive_flow_event(WINDIVERT_ADDRESS *addr)
{
	UINT addr_len = sizeof(*addr);
	UINT received;
	DWORD completed;
	DWORD wait_result;
	HANDLE waits[2] = { flow_stop_event, flow_io_event };
	BOOL ok;

	memset(&flow_ovl, 0, sizeof(flow_ovl));
	flow_ovl.hEvent = flow_io_event;
	ResetEvent(flow_io_event);
	ok = WinDivertRecvEx(flow_handle, NULL, 0, &received, 0, addr, &addr_len, &flow_ovl);
	if (!ok)
	{
		if (GetLastError() != ERROR_IO_PENDING) return false;
		wait_result = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
		if (wait_result == WAIT_OBJECT_0)
		{
			CancelIoEx(flow_handle, &flow_ovl);
			GetOverlappedResult(flow_handle, &flow_ovl, &completed, TRUE);
			return false;
		}
		if (wait_result != WAIT_OBJECT_0 + 1 ||
			!GetOverlappedResult(flow_handle, &flow_ovl, &completed, FALSE))
			return false;
	}
	return addr_len >= sizeof(*addr);
}

static DWORD WINAPI flow_worker(LPVOID ignored)
{
	WINDIVERT_ADDRESS addr;
	(void)ignored;
	while (WaitForSingleObject(flow_stop_event, 0) == WAIT_TIMEOUT)
	{
		struct winapp_flow_key key;
		struct winapp_flow *flow;
		char *process_name = NULL;
		const char *interned = NULL;
		if (!receive_flow_event(&addr))
		{
			if (WaitForSingleObject(flow_stop_event, 0) != WAIT_TIMEOUT) break;
			Sleep(10);
			continue;
		}
		flow_key_from_event(&key, &addr);
		if (addr.Event == WINDIVERT_EVENT_FLOW_ESTABLISHED && addr.Flow.ProcessId)
			process_name = process_name_for_pid(addr.Flow.ProcessId);

		EnterCriticalSection(&flow_lock);
		HASH_FIND(hh, flows, &key, sizeof(key), flow);
		if (addr.Event == WINDIVERT_EVENT_FLOW_DELETED)
		{
			if (flow && flow->endpoint_id == addr.Flow.EndpointId)
			{
				HASH_DEL(flows, flow);
				free(flow);
			}
		}
		else if (addr.Event == WINDIVERT_EVENT_FLOW_ESTABLISHED && process_name)
		{
			interned = intern_process_name(process_name);
			if (interned)
			{
				if (flow)
					HASH_DEL(flows, flow);
				else
					flow = calloc(1, sizeof(*flow));
				if (flow)
				{
					flow->key = key;
					flow->endpoint_id = addr.Flow.EndpointId;
					flow->process_name = interned;
					hash_oom = false;
					HASH_ADD(hh, flows, key, sizeof(flow->key), flow);
					if (hash_oom)
					{
						DLOG_ERR("could not add process flow to hash table\n");
						free(flow);
					}
				}
				else
					DLOG_ERR("could not allocate process flow entry; using global profiles\n");
			}
			else
			{
				if (!flow_table_full_logged)
				{
					DLOG_ERR("could not allocate process flow entry; using global profiles\n");
					flow_table_full_logged = true;
				}
			}
		}
		LeaveCriticalSection(&flow_lock);
		free(process_name);
	}
	return 0;
}

static void nsi_init(void);

bool winapp_flow_start(void)
{
	if (!applists) return true;
	nsi_init();
	if (!flow_lock_ready)
	{
		InitializeCriticalSection(&flow_lock);
		flow_lock_ready = true;
	}
	flow_io_event = CreateEventW(NULL, TRUE, FALSE, NULL);
	flow_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
	if (!flow_io_event || !flow_stop_event)
	{
		DWORD error = GetLastError();
		if (flow_io_event) CloseHandle(flow_io_event);
		if (flow_stop_event) CloseHandle(flow_stop_event);
		flow_io_event = flow_stop_event = NULL;
		w_win32_error = error;
		SetLastError(error);
		return false;
	}
	flow_handle = WinDivertOpen("true", WINDIVERT_LAYER_FLOW, 0,
		WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
	if (flow_handle == INVALID_HANDLE_VALUE)
	{
		DWORD error = GetLastError();
		flow_handle = NULL;
		CloseHandle(flow_io_event); CloseHandle(flow_stop_event);
		flow_io_event = flow_stop_event = NULL;
		w_win32_error = error;
		SetLastError(error);
		DLOG_ERR("cannot open WinDivert flow layer (error %lu)\n", error);
		return false;
	}
	flow_thread = CreateThread(NULL, 0, flow_worker, NULL, 0, NULL);
	if (!flow_thread)
	{
		DWORD error = GetLastError();
		WinDivertClose(flow_handle); flow_handle = NULL;
		CloseHandle(flow_io_event); CloseHandle(flow_stop_event);
		flow_io_event = flow_stop_event = NULL;
		w_win32_error = error;
		SetLastError(error);
		DLOG_ERR("cannot start WinDivert flow tracker (error %lu)\n", error);
		return false;
	}
	return true;
}

void winapp_flow_stop(void)
{
	if (flow_stop_event) SetEvent(flow_stop_event);
	if (flow_handle) CancelIoEx(flow_handle, &flow_ovl);
	if (flow_thread)
	{
		WaitForSingleObject(flow_thread, INFINITE);
		CloseHandle(flow_thread);
		flow_thread = NULL;
	}
	if (flow_handle)
	{
		WinDivertClose(flow_handle);
		flow_handle = NULL;
	}
	if (flow_io_event) CloseHandle(flow_io_event);
	if (flow_stop_event) CloseHandle(flow_stop_event);
	flow_io_event = flow_stop_event = NULL;
	if (flow_lock_ready)
	{
		struct winapp_flow *flow, *flow_tmp;
		EnterCriticalSection(&flow_lock);
		HASH_ITER(hh, flows, flow, flow_tmp)
		{
			HASH_DEL(flows, flow);
			free(flow);
		}
		LeaveCriticalSection(&flow_lock);
	}
}

static void nsi_init(void)
{
	if (pNsiGetAllParameters) return;
	nsi_module = GetModuleHandleW(L"nsi.dll");
	if (!nsi_module)
	{
		nsi_module = LoadLibraryW(L"nsi.dll");
		nsi_module_owned = nsi_module != NULL;
	}
	if (nsi_module)
	{
		FARPROC fn = GetProcAddress(nsi_module, "NsiGetAllParameters");
		if (fn)
			memcpy(&pNsiGetAllParameters, &fn, sizeof(pNsiGetAllParameters));
	}
}

static void fill_sockaddr_inet(SOCKADDR_INET *sa, uint8_t l3proto, const void *addr, uint16_t port)
{
	memset(sa, 0, sizeof(*sa));
	if (l3proto == IPPROTO_IPV6)
	{
		sa->Ipv6.sin6_family = AF_INET6;
		sa->Ipv6.sin6_port = WinDivertHelperHtons(port);
		if (addr) memcpy(&sa->Ipv6.sin6_addr, addr, 16);
	}
	else
	{
		sa->Ipv4.sin_family = AF_INET;
		sa->Ipv4.sin_port = WinDivertHelperHtons(port);
		if (addr) memcpy(&sa->Ipv4.sin_addr, addr, 4);
	}
}

static UINT32 nsi_pid_for_conn(uint8_t l3proto, uint8_t l4proto,
	const void *local_addr, const void *remote_addr, uint16_t local_port, uint16_t remote_port)
{
	if (!pNsiGetAllParameters) return 0;

	if (l4proto == IPPROTO_TCP)
	{
		struct nsi_tcp_conn_key key;
		struct nsi_tcp_conn_static st;
		fill_sockaddr_inet(&key.local, l3proto, local_addr, local_port);
		fill_sockaddr_inet(&key.remote, l3proto, remote_addr, remote_port);
		memset(&st, 0, sizeof(st));
		if (pNsiGetAllParameters(NSI_STORE_ACTIVE, &NPI_MS_TCP_MODULEID, NSI_TCP_ALL_TABLE,
			&key, sizeof(key), NULL, 0, NULL, 0, &st, sizeof(st)) == 0)
			return st.pid;
	}
	else if (l4proto == IPPROTO_UDP)
	{
		struct nsi_udp_endpoint_key key;
		struct nsi_udp_endpoint_static st;
		fill_sockaddr_inet(&key.local, l3proto, local_addr, local_port);
		memset(&st, 0, sizeof(st));
		if (pNsiGetAllParameters(NSI_STORE_ACTIVE, &NPI_MS_UDP_MODULEID, NSI_UDP_ENDPOINT_TABLE,
			&key, sizeof(key), NULL, 0, NULL, 0, &st, sizeof(st)) == 0)
			return st.pid;
		// Wildcard-bound UDP sockets are keyed by zero address + local port.
		fill_sockaddr_inet(&key.local, l3proto, NULL, local_port);
		memset(&st, 0, sizeof(st));
		if (pNsiGetAllParameters(NSI_STORE_ACTIVE, &NPI_MS_UDP_MODULEID, NSI_UDP_ENDPOINT_TABLE,
			&key, sizeof(key), NULL, 0, NULL, 0, &st, sizeof(st)) == 0)
			return st.pid;
	}
	return 0;
}

static bool conn_flow_key(struct winapp_flow_key *key, uint8_t l3proto, uint8_t l4proto,
	const void *local_addr, const void *remote_addr, uint16_t local_port, uint16_t remote_port)
{
	if (!local_addr || !remote_addr) return false;
	if (l4proto != IPPROTO_TCP && l4proto != IPPROTO_UDP) return false;
	memset(key, 0, sizeof(*key));
	key->protocol = l4proto;
	key->local_port = local_port;
	key->remote_port = remote_port;
	if (l3proto == IPPROTO_IPV6)
	{
		key->ipv6 = 1;
		WinDivertHelperNtohIPv6Address((const UINT32 *)local_addr, key->local_addr);
		WinDivertHelperNtohIPv6Address((const UINT32 *)remote_addr, key->remote_addr);
	}
	else if (l3proto == IPPROTO_IP)
	{
		uint32_t l4, r4;
		memcpy(&l4, local_addr, 4);
		memcpy(&r4, remote_addr, 4);
		key->ipv6 = 0;
		// WinDivert's host-order IPv6 word array stores the least-significant
		// word first, including the IPv4-mapped address used by FLOW events.
		key->local_addr[0] = WinDivertHelperNtohl(l4);
		key->remote_addr[0] = WinDivertHelperNtohl(r4);
		key->local_addr[1] = key->remote_addr[1] = 0x0000ffff;
	}
	else
		return false;
	return true;
}

const char *winapp_process_for_conn(uint8_t l3proto, uint8_t l4proto,
	const void *local_addr, const void *remote_addr, uint16_t local_port, uint16_t remote_port)
{
	struct winapp_flow_key key, rev_key;
	struct winapp_flow *flow;
	const char *process_name = NULL;
	bool has_rev;
	if (!applists || !flow_lock_ready || !conn_flow_key(&key, l3proto, l4proto, local_addr, remote_addr, local_port, remote_port))
		return NULL;
	has_rev = conn_flow_key(&rev_key, l3proto, l4proto, remote_addr, local_addr, remote_port, local_port);
	EnterCriticalSection(&flow_lock);
	HASH_FIND(hh, flows, &key, sizeof(key), flow);
	if (!flow && has_rev)
		HASH_FIND(hh, flows, &rev_key, sizeof(rev_key), flow);
	if (flow) process_name = flow->process_name;
	LeaveCriticalSection(&flow_lock);
	if (process_name) return process_name;

	// If the packet arrived before the WinDivert FLOW event, query nsi.dll by tuple
	// (trying both orientations in case the first packet came from the remote side).
	UINT32 pid = nsi_pid_for_conn(l3proto, l4proto, local_addr, remote_addr, local_port, remote_port);
	if (!pid)
		pid = nsi_pid_for_conn(l3proto, l4proto, remote_addr, local_addr, remote_port, local_port);
	if (pid)
	{
		char *name = process_name_for_pid(pid);
		if (name)
		{
			EnterCriticalSection(&flow_lock);
			process_name = intern_process_name(name);
			LeaveCriticalSection(&flow_lock);
			free(name);
		}
	}
	return process_name;
}

void winapp_cleanup(void)
{
	struct winapp_flow *flow, *flow_tmp;
	struct winapp_applist *list, *list_tmp;
	struct winapp_string *item, *item_tmp;
	winapp_flow_stop();
	HASH_ITER(hh, flows, flow, flow_tmp)
	{
		HASH_DEL(flows, flow);
		free(flow);
	}
	HASH_ITER(hh, applists, list, list_tmp)
	{
		HASH_ITER(hh, list->items, item, item_tmp)
		{
			HASH_DEL(list->items, item);
			free(item->name); free(item);
		}
		HASH_DEL(applists, list);
		free(list->name); free(list);
	}
	HASH_ITER(hh, process_names, item, item_tmp)
	{
		HASH_DEL(process_names, item);
		free(item->name); free(item);
	}
	if (nsi_module_owned && nsi_module)
	{
		FreeLibrary(nsi_module);
		nsi_module_owned = false;
	}
	nsi_module = NULL;
	pNsiGetAllParameters = NULL;
	if (flow_lock_ready)
	{
		DeleteCriticalSection(&flow_lock);
		flow_lock_ready = false;
	}
}

#else

bool winapp_add_applist(const char *spec) { (void)spec; return false; }
bool winapp_applist_exists(const char *name) { (void)name; return false; }
bool winapp_process_in_list(const char *list_name, const char *process_name)
{
	(void)list_name; (void)process_name;
	return false;
}
bool winapp_flow_start(void) { return true; }
void winapp_flow_stop(void) {}
void winapp_cleanup(void) {}
const char *winapp_process_for_conn(uint8_t l3proto, uint8_t l4proto,
	const void *local_addr, const void *remote_addr, uint16_t local_port, uint16_t remote_port)
{
	(void)l3proto; (void)l4proto; (void)local_addr; (void)remote_addr;
	(void)local_port; (void)remote_port;
	return NULL;
}

#endif
