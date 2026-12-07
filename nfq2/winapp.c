#include "winapp.h"

#if defined(__CYGWIN__) || defined(_WIN32)

#include <windows.h>
#include "windivert/windivert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <wchar.h>

extern int DLOG_ERR(const char *format, ...);
extern uint32_t w_win32_error;

#define WINAPP_RULE_MAX 256
#define WINAPP_FLOW_MAX 8192
#define WINAPP_FLOW_BUCKETS 16384
#define WINAPP_PATH_MAX 4096

struct winapp_rule
{
	wchar_t *path;
	char *profile;
};

struct winapp_flow
{
	UINT64 endpoint_id;
	UINT8 protocol;
	UINT8 ipv6;
	UINT32 local_addr[4];
	UINT32 remote_addr[4];
	UINT16 local_port;
	UINT16 remote_port;
	INT32 next;
	const char *profile;
	bool used;
};

static struct winapp_rule rules[WINAPP_RULE_MAX];
static size_t rule_count;
static struct winapp_flow flows[WINAPP_FLOW_MAX];
static INT32 flow_buckets[WINAPP_FLOW_BUCKETS];
static INT32 flow_free[WINAPP_FLOW_MAX];
static size_t flow_free_count;
static bool flow_table_full_logged;
static CRITICAL_SECTION flow_lock;
static bool flow_lock_ready;
static HANDLE flow_handle;
static HANDLE flow_thread;
static volatile LONG flow_stop_requested;

static wchar_t *normalize_path_w(const wchar_t *path)
{
	wchar_t full[WINAPP_PATH_MAX];
	wchar_t *copy;
	DWORD n = GetFullPathNameW(path, WINAPP_PATH_MAX, full, NULL);
	if (!n || n >= WINAPP_PATH_MAX)
		return NULL;
	for (wchar_t *p = full; *p; p++) if (*p == L'/') *p = L'\\';
	CharLowerBuffW(full, n);
	copy = malloc((wcslen(full) + 1) * sizeof(*copy));
	if (copy) wcscpy(copy, full);
	return copy;
}

static wchar_t *normalize_path_utf8(const char *path)
{
	int n;
	wchar_t wide[WINAPP_PATH_MAX];
	if (!path || !(n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide, WINAPP_PATH_MAX)))
		return NULL;
	return normalize_path_w(wide);
}

static void trim(char *s)
{
	size_t n = strlen(s);
	while (n && isspace((unsigned char)s[n-1])) s[--n] = 0;
	char *p = s;
	while (*p && isspace((unsigned char)*p)) p++;
	if (p != s) memmove(s, p, strlen(p) + 1);
}

bool winapp_add_rule(const char *spec)
{
	char *tmp, *sep;
	if (!spec || !(tmp = strdup(spec))) return false;
	sep = strrchr(tmp, '=');
	if (!sep || sep == tmp || !sep[1])
	{
		free(tmp);
		return false;
	}
	*sep++ = 0;
	trim(tmp);
	trim(sep);
	if (!*tmp || !*sep)
	{
		free(tmp);
		return false;
	}
	wchar_t *path = normalize_path_utf8(tmp);
	if (!path)
	{
		free(tmp);
		return false;
	}
	for (size_t i = 0; i < rule_count; i++)
	{
		if (!wcscmp(rules[i].path, path))
		{
			char *profile = strdup(sep);
			if (!profile)
			{
				free(path);
				free(tmp);
				return false;
			}
			free(rules[i].profile);
			rules[i].profile = profile;
			free(path);
			free(tmp);
			return true;
		}
	}
	if (rule_count >= WINAPP_RULE_MAX)
	{
		free(path);
		free(tmp);
		return false;
	}
	rules[rule_count].path = path;
	rules[rule_count].profile = strdup(sep);
	free(tmp);
	if (!rules[rule_count].profile)
	{
		free(rules[rule_count].path);
		rules[rule_count].path = NULL;
		return false;
	}
	rule_count++;
	return true;
}

bool winapp_load_rules(const char *filename)
{
	FILE *f = fopen(filename, "r");
	char line[WINAPP_PATH_MAX + 512];
	bool ok = true;
	if (!f) return false;
	while (fgets(line, sizeof(line), f))
	{
		if (!strchr(line, '\n') && !feof(f))
		{
			DLOG_ERR("app profile rule is too long in '%s'\n", filename);
			ok = false;
			break;
		}
		trim(line);
		if (!*line || *line == '#') continue;
		if (!winapp_add_rule(line))
		{
			DLOG_ERR("bad --app-profile-file rule: %s\n", line);
			ok = false;
			break;
		}
	}
	fclose(f);
	return ok;
}

bool winapp_has_rules(void)
{
	return rule_count != 0;
}

bool winapp_validate_rules(winapp_profile_exists_fn profile_exists)
{
	for (size_t i = 0; i < rule_count; i++)
	{
		if (!profile_exists || !profile_exists(rules[i].profile))
		{
			DLOG_ERR("app profile rule references unknown profile '%s'\n", rules[i].profile);
			return false;
		}
	}
	return true;
}

bool winapp_is_app_only_profile(const char *name)
{
	if (!name) return false;
	for (size_t i = 0; i < rule_count; i++)
		if (!strcmp(rules[i].profile, name)) return true;
	return false;
}

static const char *profile_for_pid(UINT32 pid)
{
	HANDLE process;
	wchar_t path[WINAPP_PATH_MAX];
	DWORD n = sizeof(path);
	wchar_t *normalized;
	const char *profile = NULL;
	if (!pid || !(process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid))) return NULL;
	n = WINAPP_PATH_MAX;
	if (!QueryFullProcessImageNameW(process, 0, path, &n))
	{
		CloseHandle(process);
		return NULL;
	}
	CloseHandle(process);
	normalized = normalize_path_w(path);
	if (!normalized) return NULL;
	for (size_t i = 0; i < rule_count; i++)
	{
		if (!wcscmp(normalized, rules[i].path))
		{
			profile = rules[i].profile;
			break;
		}
	}
	free(normalized);
	return profile;
}

static UINT32 flow_hash(const UINT32 *local_addr, const UINT32 *remote_addr,
	UINT16 local_port, UINT16 remote_port, UINT8 protocol, bool ipv6)
{
	const UINT8 *bytes = (const UINT8 *)local_addr;
	UINT32 h = 2166136261u;
	for (size_t i = 0; i < 16; i++) h = (h ^ bytes[i]) * 16777619u;
	bytes = (const UINT8 *)remote_addr;
	for (size_t i = 0; i < 16; i++) h = (h ^ bytes[i]) * 16777619u;
	h = (h ^ (UINT8)local_port) * 16777619u;
	h = (h ^ (UINT8)(local_port >> 8)) * 16777619u;
	h = (h ^ (UINT8)remote_port) * 16777619u;
	h = (h ^ (UINT8)(remote_port >> 8)) * 16777619u;
	h = (h ^ protocol) * 16777619u;
	h = (h ^ (UINT8)ipv6) * 16777619u;
	return h % WINAPP_FLOW_BUCKETS;
}

static bool flow_tuple_matches(const struct winapp_flow *f, const UINT32 *local_addr,
	const UINT32 *remote_addr, UINT16 local_port, UINT16 remote_port, UINT8 protocol, bool ipv6)
{
	return f->used && f->protocol == protocol && f->ipv6 == ipv6 &&
		f->local_port == local_port && f->remote_port == remote_port &&
		!memcmp(f->local_addr, local_addr, sizeof(f->local_addr)) &&
		!memcmp(f->remote_addr, remote_addr, sizeof(f->remote_addr));
}

static void remove_flow(UINT64 endpoint_id, const UINT32 *local_addr, const UINT32 *remote_addr,
	UINT16 local_port, UINT16 remote_port, UINT8 protocol, bool ipv6)
{
	UINT32 bucket = flow_hash(local_addr, remote_addr, local_port, remote_port, protocol, ipv6);
	INT32 *link = &flow_buckets[bucket];
	while (*link >= 0)
	{
		struct winapp_flow *f = &flows[*link];
		if (f->endpoint_id == endpoint_id && flow_tuple_matches(f, local_addr, remote_addr,
			local_port, remote_port, protocol, ipv6))
		{
			INT32 index = *link;
			*link = f->next;
			memset(f, 0, sizeof(*f));
			flow_free[flow_free_count++] = index;
			return;
		}
		link = &f->next;
	}
}

static DWORD WINAPI flow_worker(LPVOID ignored)
{
	WINDIVERT_ADDRESS addr;
	(void)ignored;
	while (!InterlockedCompareExchange(&flow_stop_requested, 0, 0))
	{
		if (!WinDivertRecv(flow_handle, NULL, 0, NULL, &addr))
		{
			if (InterlockedCompareExchange(&flow_stop_requested, 0, 0)) break;
			Sleep(10);
			continue;
		}
		const char *profile = NULL;
		const UINT32 *local_addr = addr.Flow.LocalAddr;
		const UINT32 *remote_addr = addr.Flow.RemoteAddr;
		UINT16 local_port = addr.Flow.LocalPort;
		UINT16 remote_port = addr.Flow.RemotePort;
		UINT8 protocol = addr.Flow.Protocol;
		bool ipv6 = addr.IPv6;
		if (addr.Event == WINDIVERT_EVENT_FLOW_ESTABLISHED && addr.Flow.ProcessId)
			profile = profile_for_pid(addr.Flow.ProcessId);
		EnterCriticalSection(&flow_lock);
		if (addr.Event == WINDIVERT_EVENT_FLOW_DELETED)
		{
			remove_flow(addr.Flow.EndpointId, local_addr, remote_addr,
				local_port, remote_port, protocol, ipv6);
		}
		else if (addr.Event == WINDIVERT_EVENT_FLOW_ESTABLISHED && addr.Flow.ProcessId)
		{
			if (profile)
			{
				if (!flow_free_count)
				{
					if (!flow_table_full_logged)
					{
						DLOG_ERR("per-app flow table is full; new app flows will use global profiles\n");
						flow_table_full_logged = true;
					}
					LeaveCriticalSection(&flow_lock);
					continue;
				}
				INT32 i = flow_free[--flow_free_count];
				struct winapp_flow *f = &flows[i];
				memset(f, 0, sizeof(*f));
				f->endpoint_id = addr.Flow.EndpointId;
				f->protocol = protocol;
				f->ipv6 = ipv6;
				memcpy(f->local_addr, local_addr, sizeof(f->local_addr));
				memcpy(f->remote_addr, remote_addr, sizeof(f->remote_addr));
				f->local_port = local_port;
				f->remote_port = remote_port;
				UINT32 bucket = flow_hash(f->local_addr, f->remote_addr, local_port, remote_port, protocol, ipv6);
				f->next = flow_buckets[bucket];
				flow_buckets[bucket] = i;
				f->profile = profile;
				f->used = true;
			}
		}
		LeaveCriticalSection(&flow_lock);
	}
	return 0;
}

bool winapp_flow_start(void)
{
	if (!rule_count) return true;
	if (!flow_lock_ready)
	{
		InitializeCriticalSection(&flow_lock);
		flow_lock_ready = true;
	}
	memset(flows, 0, sizeof(flows));
	for (size_t i = 0; i < WINAPP_FLOW_BUCKETS; i++) flow_buckets[i] = -1;
	for (size_t i = 0; i < WINAPP_FLOW_MAX; i++) flow_free[i] = (INT32)(WINAPP_FLOW_MAX - i - 1);
	flow_free_count = WINAPP_FLOW_MAX;
	flow_table_full_logged = false;
	InterlockedExchange(&flow_stop_requested, 0);
	flow_handle = WinDivertOpen("true", WINDIVERT_LAYER_FLOW, 0,
		WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
	if (flow_handle == INVALID_HANDLE_VALUE)
	{
		DWORD error = GetLastError();
		flow_handle = NULL;
		w_win32_error = error;
		SetLastError(error);
		DLOG_ERR("cannot open WinDivert flow layer (error %lu)\n", error);
		return false;
	}
	flow_thread = CreateThread(NULL, 0, flow_worker, NULL, 0, NULL);
	if (!flow_thread)
	{
		DWORD error = GetLastError();
		w_win32_error = error;
		SetLastError(error);
		DLOG_ERR("cannot start WinDivert flow tracker (error %lu)\n", error);
		WinDivertClose(flow_handle);
		flow_handle = NULL;
		return false;
	}
	return true;
}

void winapp_flow_stop(void)
{
	if (flow_thread)
		CancelSynchronousIo(flow_thread);
	if (flow_handle)
	{
		InterlockedExchange(&flow_stop_requested, 1);
		WinDivertClose(flow_handle);
		flow_handle = NULL;
	}
	if (flow_thread)
	{
		WaitForSingleObject(flow_thread, INFINITE);
		CloseHandle(flow_thread);
		flow_thread = NULL;
	}
}

const char *winapp_profile_for_packet(const uint8_t *packet, size_t len, bool outbound)
{
	PWINDIVERT_IPHDR ip = NULL;
	PWINDIVERT_IPV6HDR ip6 = NULL;
	PWINDIVERT_TCPHDR tcp = NULL;
	PWINDIVERT_UDPHDR udp = NULL;
	UINT8 protocol = 0;
	UINT16 sport, dport;
	UINT32 src_addr[4], dst_addr[4], local_addr[4], remote_addr[4];
	UINT16 local_port, remote_port;
	bool ipv6;
	INT32 index;
	if (!rule_count || !flow_lock_ready || !WinDivertHelperParsePacket(packet, (UINT)len, &ip, &ip6, &protocol,
		NULL, NULL, &tcp, &udp, NULL, NULL, NULL, NULL)) return NULL;
	if (tcp)
	{
		sport = WinDivertHelperNtohs(tcp->SrcPort); dport = WinDivertHelperNtohs(tcp->DstPort);
	}
	else if (udp)
	{
		sport = WinDivertHelperNtohs(udp->SrcPort); dport = WinDivertHelperNtohs(udp->DstPort);
	}
	else return NULL;
	if (ip)
	{
		ipv6 = false;
		// Flow addresses are IPv4-mapped IPv6 host-order words; WinDivert
		// stores the least-significant 32-bit word at index 0.
		src_addr[0] = WinDivertHelperNtohl(ip->SrcAddr);
		dst_addr[0] = WinDivertHelperNtohl(ip->DstAddr);
		src_addr[1] = dst_addr[1] = 0x0000ffff;
		src_addr[2] = src_addr[3] = dst_addr[2] = dst_addr[3] = 0;
	}
	else if (ip6)
	{
		ipv6 = true;
		WinDivertHelperNtohIPv6Address(ip6->SrcAddr, src_addr);
		WinDivertHelperNtohIPv6Address(ip6->DstAddr, dst_addr);
	}
	else return NULL;
	if (outbound)
	{
		memcpy(local_addr, src_addr, sizeof(local_addr));
		memcpy(remote_addr, dst_addr, sizeof(remote_addr));
		local_port = sport; remote_port = dport;
	}
	else
	{
		memcpy(local_addr, dst_addr, sizeof(local_addr));
		memcpy(remote_addr, src_addr, sizeof(remote_addr));
		local_port = dport; remote_port = sport;
	}
	EnterCriticalSection(&flow_lock);
	index = flow_buckets[flow_hash(local_addr, remote_addr, local_port, remote_port, protocol, ipv6)];
	while (index >= 0)
	{
		struct winapp_flow *f = &flows[index];
		if (flow_tuple_matches(f, local_addr, remote_addr, local_port, remote_port, protocol, ipv6))
		{
			const char *profile = f->profile;
			LeaveCriticalSection(&flow_lock);
			return profile;
		}
		index = f->next;
	}
	LeaveCriticalSection(&flow_lock);
	return NULL;
}

#else

bool winapp_add_rule(const char *spec) { (void)spec; return false; }
bool winapp_load_rules(const char *filename) { (void)filename; return false; }
bool winapp_validate_rules(winapp_profile_exists_fn profile_exists) { (void)profile_exists; return true; }
bool winapp_is_app_only_profile(const char *name) { (void)name; return false; }
bool winapp_has_rules(void) { return false; }
bool winapp_flow_start(void) { return true; }
void winapp_flow_stop(void) {}
const char *winapp_profile_for_packet(const uint8_t *packet, size_t len, bool outbound)
{
	(void)packet; (void)len; (void)outbound;
	return NULL;
}

#endif
