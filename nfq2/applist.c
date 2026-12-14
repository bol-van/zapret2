#include "applist.h"

#if HAS_APPLIST == 1

#ifdef __CYGWIN__

#define _WIN32_WINNT 0x0600  	 // Windows Vista
#define NTDDI_VERSION 0x06000000 // NTDDI_VISTA
#define _WS2IPDEF_

#include <windows.h>
#include "nthacks.h"
#include <limits.h>
#include <wchar.h>

// prevent windows and posix header conflict
#include <netinet/in.h>
#define _NETIOAPI_H_
typedef struct in6_addr IN6_ADDR, *PIN6_ADDR, *LPIN6_ADDR;
#include <iphlpapi.h>
#include <iptypes.h>

#endif

#include <errno.h>
#include <ifaddrs.h>

#include "helpers.h"
#include "params.h"

#undef uthash_nonfatal_oom
#define uthash_nonfatal_oom(item) ut_oom_recover(item)
static bool oom = false;
static void ut_oom_recover(void *item)
{
	oom = true;
}

#define APP_PATH_MAX 1024

static struct appfilter *appfilter_entry_alloc(const struct applist *applist)
{
	struct appfilter *entry = malloc(sizeof(struct appfilter));
	if (entry) entry->applist = applist;
	return entry;
}
static struct appfilter *appfilter_search(struct appfilter_head *head, const struct applist *applist)
{
	struct appfilter *entry;
	if (applist)
		LIST_FOREACH(entry, head, next)
			if (entry->applist == applist) return entry;
	return NULL;
}
struct appfilter *appfilter_add(struct appfilter_head *head, const struct applist *applist)
{
	struct appfilter *entry = appfilter_entry_alloc(applist);
	if (entry) LIST_INSERT_HEAD(head, entry, next);
	return entry;
}
struct appfilter *appfilter_add_checked(struct appfilter_head *head, const struct applist *applist)
{
	struct appfilter *entry = appfilter_search(head, applist);
	return entry ? entry : appfilter_add(head, applist);

}
bool appfilter_copy(struct appfilter_head *to, const struct appfilter_head *from)
{
	struct appfilter *item, *entry;

	LIST_FOREACH(item, from, next)
		if (!appfilter_add_checked(to, item->applist))
			return false;
	return true;
}
void appfilter_destroy(struct appfilter_head *head)
{
	struct appfilter *entry;
	while ((entry = LIST_FIRST(head)))
	{
		LIST_REMOVE(entry, next);
		free(entry);
	}
}


static void applist_entry_destroy(struct applist *entry)
{
	strpool_destroy(&entry->items);
	free(entry->str);
	free(entry);
}
void applist_destroy(struct applist_head *head)
{
	struct applist *entry;
	while ((entry = LIST_FIRST(head)))
	{
		LIST_REMOVE(entry, next);
		applist_entry_destroy(entry);
	}
}
struct applist *applist_search(struct applist_head *head, const char *name)
{
	struct applist *entry;
	if (name)
		LIST_FOREACH(entry, head, next)
			if (!strcmp(entry->str, name))
				return entry;
	return NULL;
}
static struct applist *applist_entry_alloc(const char *name)
{
	struct applist *entry = malloc(sizeof(struct applist));
	if (!entry) return NULL;
	if (name)
	{
		if (!(entry->str = strdup(name)))
		{
			free(entry);
			return NULL;
		}
		entry->items = NULL;
	}
	else
		entry->str = NULL;
	return entry;
}
static struct applist *applist_add_unchecked(struct applist_head *head, const char *name)
{
	struct applist *entry = applist_entry_alloc(name);;
	if (entry) LIST_INSERT_HEAD(head, entry, next);
	return entry;
}
static struct applist *applist_add_checked(struct applist_head *head, const char *name)
{
	struct applist *entry = applist_search(head, name);
	return entry ? entry : applist_add_unchecked(head, name);
}



#ifdef __CYGWIN__

// result is malloced
static char *process_name_from_wide(LPCWSTR path)
{
	LPCWSTR base = path, p;
	LPWSTR lower;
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

// strips path , lowers chars, utf-8 compatible. result is malloc-ed
static char *normalize_process_name(const char *input)
{
	WCHAR wide[APP_PATH_MAX];
	if (!input || !*input || !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input, -1, wide, APP_PATH_MAX)) return NULL;
	return process_name_from_wide(wide);
}

static bool applist_add_process(struct applist *list, const char *input)
{
	char *normalized = normalize_process_name(input);
	if (!normalized) return false;
	bool ok = strpool_add_checked(&list->items, normalized);
	free(normalized);
	return ok;
}

#else

static bool applist_add_process(struct applist *list, const char *input)
{
	// not implemented
	return strpool_add_checked(&list->items, input);
}


#endif


static bool applist_load_file(struct applist *list, const char *filename)
{
	FILE *f = fopen(filename, "r");
	if (!f)
	{
		DLOG_ERR("applist_load_file: cannot open list '%s' : %s\n", filename, strerror(errno));
		return false;
	}

	char line[APP_PATH_MAX];
	bool first_line = true, ok = true;

	while (fgets(line, sizeof(line), f))
	{
		if (!strchr(line, '\n') && !feof(f))
		{
			DLOG_ERR("applist_load_file: process name is too long in applist '%s'\n", filename);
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
			ok = false;
			break;
		}
	}
	if (ferror(f))
	{
		DLOG_ERR("applist_load_file: cannot load list '%s' : %s\n", filename, strerror(errno));
		ok = false;
	}
	fclose(f);
	return ok;
}

bool applist_add_spec(struct applist_head *head, const char *spec)
{
	char *copy, *sep, *p;
	struct applist *list;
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
	if (!(list = applist_add_checked(head, copy)))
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

typedef struct {
	uint32_t* ipv4;
	size_t ipv4_count;
	struct in6_addr* ipv6;
	size_t ipv6_count;
	uint64_t last_update_ms;
} LocalIpCache;

static LocalIpCache g_ip_cache = { NULL, 0, NULL, 0, 0 };

static void UpdateLocalIpCache(void)
{
	uint64_t now = boottime_ms();
	if (now - g_ip_cache.last_update_ms < 1000 && g_ip_cache.last_update_ms) return;
	g_ip_cache.last_update_ms = now;

	struct ifaddrs* ifaddr = NULL;
	if (getifaddrs(&ifaddr) == -1 || !ifaddr) return;

	size_t v4_total = 0;
	size_t v6_total = 0;

	for (struct ifaddrs* ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next)
	{
		if (!ifa->ifa_addr) continue;
		int fam = ifa->ifa_addr->sa_family;
		if (fam == AF_INET) v4_total++;
		else if (fam == AF_INET6) v6_total++;
	}

	uint32_t* new_v4 = v4_total ? (uint32_t*)realloc(g_ip_cache.ipv4, v4_total * sizeof(uint32_t)) : NULL;
	struct in6_addr* new_v6 = v6_total ? (struct in6_addr*)realloc(g_ip_cache.ipv6, v6_total * sizeof(struct in6_addr)) : NULL;

	if ((v4_total == 0 || new_v4 != NULL) && (v6_total == 0 || new_v6 != NULL))
	{
		if (v4_total == 0) free(g_ip_cache.ipv4);
		if (v6_total == 0) free(g_ip_cache.ipv6);

		g_ip_cache.ipv4 = new_v4;
		g_ip_cache.ipv6 = new_v6;
		g_ip_cache.ipv4_count = 0;
		g_ip_cache.ipv6_count = 0;

		for (struct ifaddrs* ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next)
		{
			if (!ifa->ifa_addr) continue;
			int fam = ifa->ifa_addr->sa_family;

			if (fam == AF_INET)
			{
				uint32_t addr = ((struct sockaddr_in*)ifa->ifa_addr)->sin_addr.s_addr;
				if (addr) g_ip_cache.ipv4[g_ip_cache.ipv4_count++] = addr;
			}
			else if (fam == AF_INET6)
			{
				g_ip_cache.ipv6[g_ip_cache.ipv6_count++] = ((struct sockaddr_in6*)ifa->ifa_addr)->sin6_addr;
			}
		}
	}

	freeifaddrs(ifaddr);
}
static void ClearLocalIpCache(void)
{
	free(g_ip_cache.ipv4);
	g_ip_cache.ipv4 = NULL;
	free(g_ip_cache.ipv6);
	g_ip_cache.ipv6 = NULL;
}

bool IsLocalIpv4(uint32_t ip_net_order)
{
	if ((ip_net_order & 0x000000FF) == 0x7F) return true; // 127.0.0.0/8

	UpdateLocalIpCache();

	for (size_t i = 0; i < g_ip_cache.ipv4_count; i++)
		if (g_ip_cache.ipv4[i] == ip_net_order) return true;
	return false;
}
bool IsLocalIpv6(const void* ip6_bytes)
{
	if (!ip6_bytes) return false;

	if (IN6_IS_ADDR_LOOPBACK((const struct in6_addr*)ip6_bytes)) return true;

	UpdateLocalIpCache();

	for (size_t i = 0; i < g_ip_cache.ipv6_count; i++)
		if (!memcmp(&g_ip_cache.ipv6[i], ip6_bytes, sizeof(struct in6_addr)))
			return true;
	return false;
}



#ifdef __CYGWIN__
static DWORD app_process_for_conn_tcp4(uint8_t l3proto, uint8_t l4proto, DWORD src_addr, DWORD dst_addr, uint16_t src_port, uint16_t dst_port)
{
	PMIB_TCPTABLE2 TcpTable = NULL;
	ULONG res, bufSize = 0;
	DWORD k, Pid;

	while ((res = GetTcpTable2(TcpTable, &bufSize, FALSE)) == ERROR_INSUFFICIENT_BUFFER)
	{
		free(TcpTable);
		if (!(TcpTable = malloc(bufSize)))
			return 0;
	}
	Pid = 0;
	if (res == NO_ERROR)
	{
		bool b_src_local = IsLocalIpv4(src_addr);
		bool b_dst_local = IsLocalIpv4(dst_addr);
		// check non-listening STATES with filled 4-tuple
		for (k = 0; k < TcpTable->dwNumEntries; k++)
		{
			if (TcpTable->table[k].dwState != MIB_TCP_STATE_LISTEN &&
				(b_src_local && TcpTable->table[k].dwLocalAddr == src_addr && TcpTable->table[k].dwLocalPort == src_port && TcpTable->table[k].dwRemoteAddr == dst_addr && TcpTable->table[k].dwRemotePort == dst_port ||
				b_dst_local && TcpTable->table[k].dwLocalAddr == dst_addr && TcpTable->table[k].dwLocalPort == dst_port && TcpTable->table[k].dwRemoteAddr == src_addr && TcpTable->table[k].dwRemotePort == src_port))
			{
				Pid = TcpTable->table[k].dwOwningPid;
				break;
			}
		}
		if (!Pid)
		{
			// check specific IP binds
			for (k = 0; k < TcpTable->dwNumEntries; k++)
			{
				if (TcpTable->table[k].dwState == MIB_TCP_STATE_LISTEN && (
					b_src_local && TcpTable->table[k].dwLocalAddr == src_addr && TcpTable->table[k].dwLocalPort == src_port ||
					b_dst_local && TcpTable->table[k].dwLocalAddr == dst_addr && TcpTable->table[k].dwLocalPort == dst_port))
				{
					Pid = TcpTable->table[k].dwOwningPid;
					break;
				}
			}
			if (!Pid)
			{
				// then check 0.0.0.0 binds
				for (k = 0; k < TcpTable->dwNumEntries; k++)
				{
					if (TcpTable->table[k].dwState == MIB_TCP_STATE_LISTEN && !TcpTable->table[k].dwLocalAddr && (
						b_src_local && TcpTable->table[k].dwLocalPort == src_port ||
						b_dst_local && TcpTable->table[k].dwLocalPort == dst_port))
					{
						Pid = TcpTable->table[k].dwOwningPid;
						break;
					}
				}
			}
		}
	}
	free(TcpTable);
	return Pid;
}
static DWORD app_process_for_conn_udp4(uint8_t l3proto, uint8_t l4proto, DWORD src_addr, DWORD dst_addr, uint16_t src_port, uint16_t dst_port)
{
	PMIB_UDPTABLE_OWNER_PID UdpTable = NULL;
	DWORD Pid, k, res, bufSize = 0;

	while ((res = GetExtendedUdpTable(UdpTable, &bufSize, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0)) == ERROR_INSUFFICIENT_BUFFER)
	{
		free(UdpTable);
		if (!(UdpTable = malloc(bufSize)))
			return 0;
	}
	Pid = 0;
	if (res == NO_ERROR)
	{
		bool b_src_local = IsLocalIpv4(src_addr);
		bool b_dst_local = IsLocalIpv4(dst_addr);
		// first check specific IP binds
		for (k = 0; k < UdpTable->dwNumEntries; k++)
		{
			if (b_src_local && UdpTable->table[k].dwLocalAddr == src_addr && UdpTable->table[k].dwLocalPort == src_port ||
				b_dst_local && UdpTable->table[k].dwLocalAddr == dst_addr && UdpTable->table[k].dwLocalPort == dst_port)
			{
				Pid = UdpTable->table[k].dwOwningPid;
				break;
			}
		}
		if (!Pid)
		{
			// then check 0.0.0.0 binds
			for (k = 0; k < UdpTable->dwNumEntries; k++)
			{
				if (UdpTable->table[k].dwLocalAddr == 0 && (b_src_local && UdpTable->table[k].dwLocalPort == src_port || b_dst_local && UdpTable->table[k].dwLocalPort == dst_port))
				{
					Pid = UdpTable->table[k].dwOwningPid;
					break;
				}
			}
		}
	}
	free(UdpTable);
	return Pid;
}
static DWORD app_process_for_conn_tcp6(uint8_t l3proto, uint8_t l4proto, const void *src_addr, const void *dst_addr, uint16_t src_port, uint16_t dst_port)
{
	static const uint8_t zero_ip6[16] = { 0 };
	PMIB_TCP6TABLE2 TcpTable = NULL;
	ULONG res, bufSize = 0;
	DWORD k, Pid;

	while ((res = GetTcp6Table2(TcpTable, &bufSize, FALSE)) == ERROR_INSUFFICIENT_BUFFER)
	{
		free(TcpTable);
		if (!(TcpTable = malloc(bufSize)))
			return 0;
	}
	Pid = 0;
	if (res == NO_ERROR)
	{
		bool b_src_local = IsLocalIpv6(src_addr);
		bool b_dst_local = IsLocalIpv6(dst_addr);
		// check non-listening STATES with filled 4-tuple
		for (k = 0; k < TcpTable->dwNumEntries; k++)
		{
			if (TcpTable->table[k].State != MIB_TCP_STATE_LISTEN &&
				(b_src_local && TcpTable->table[k].dwLocalPort == src_port && TcpTable->table[k].dwRemotePort == dst_port && !memcmp(&TcpTable->table[k].LocalAddr, src_addr, 16) && !memcmp(&TcpTable->table[k].RemoteAddr, dst_addr, 16) ||
				b_dst_local && TcpTable->table[k].dwLocalPort == dst_port && TcpTable->table[k].dwRemotePort == src_port && !memcmp(&TcpTable->table[k].LocalAddr, dst_addr, 16) && !memcmp(&TcpTable->table[k].RemoteAddr, src_addr, 16)))
			{
				Pid = TcpTable->table[k].dwOwningPid;
				break;
			}
		}
		if (!Pid)
		{
			// check specific IP binds
			for (k = 0; k < TcpTable->dwNumEntries; k++)
			{
				if (TcpTable->table[k].State == MIB_TCP_STATE_LISTEN && (
					b_src_local && TcpTable->table[k].dwLocalPort == src_port && !memcmp(&TcpTable->table[k].LocalAddr, src_addr, 16) ||
					b_dst_local && TcpTable->table[k].dwLocalPort == dst_port && !memcmp(&TcpTable->table[k].LocalAddr, dst_addr, 16)))
				{
					Pid = TcpTable->table[k].dwOwningPid;
					break;
				}
			}
			if (!Pid)
			{
				// then check :: (in6addr_any) binds
				for (k = 0; k < TcpTable->dwNumEntries; k++)
				{
					if (TcpTable->table[k].State == MIB_TCP_STATE_LISTEN && !memcmp(&TcpTable->table[k].LocalAddr, zero_ip6, 16) && (
						b_src_local && TcpTable->table[k].dwLocalPort == src_port ||
						b_dst_local && TcpTable->table[k].dwLocalPort == dst_port))
					{
						Pid = TcpTable->table[k].dwOwningPid;
						break;
					}
				}
			}
		}
	}
	free(TcpTable);
	return Pid;
}
static DWORD app_process_for_conn_udp6(uint8_t l3proto, uint8_t l4proto, const void *src_addr, const void *dst_addr, uint16_t src_port, uint16_t dst_port)
{
	static const uint8_t zero_ip6[16] = { 0 };
	PMIB_UDP6TABLE_OWNER_PID UdpTable = NULL;
	DWORD Pid, k, res, bufSize = 0;

	while ((res = GetExtendedUdpTable(UdpTable, &bufSize, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0)) == ERROR_INSUFFICIENT_BUFFER)
	{
		free(UdpTable);
		if (!(UdpTable = malloc(bufSize)))
			return 0;
	}
	Pid = 0;
	if (res == NO_ERROR)
	{
		bool b_src_local = IsLocalIpv6(src_addr);
		bool b_dst_local = IsLocalIpv6(dst_addr);
		// first check specific IP binds
		for (k = 0; k < UdpTable->dwNumEntries; k++)
		{
			if (b_src_local && UdpTable->table[k].dwLocalPort == src_port && !memcmp(UdpTable->table[k].ucLocalAddr, src_addr, 16) ||
				b_dst_local && UdpTable->table[k].dwLocalPort == dst_port && !memcmp(UdpTable->table[k].ucLocalAddr, dst_addr, 16))
			{
				Pid = UdpTable->table[k].dwOwningPid;
				break;
			}
		}
		if (!Pid)
		{
			// then check :: (in6addr_any) binds
			for (k = 0; k < UdpTable->dwNumEntries; k++)
			{
				if (!memcmp(UdpTable->table[k].ucLocalAddr, zero_ip6, 16) && (
					b_src_local && UdpTable->table[k].dwLocalPort == src_port ||
					b_dst_local && UdpTable->table[k].dwLocalPort == dst_port))
				{
					Pid = UdpTable->table[k].dwOwningPid;
					break;
				}
			}
		}
	}
	free(UdpTable);
	return Pid;
}

static char *process_name_for_pid(UINT32 pid)
{
	SYSTEM_PROCESS_ID_INFORMATION info;
	WCHAR stack_buf[512];
	LPWSTR dyn_buf = NULL;
	LPWSTR buf = stack_buf;
	NTSTATUS status;
	char *name = NULL;

	if (!pid) return NULL;

	memset(&info, 0, sizeof(info));
	info.ProcessId = (HANDLE)(ULONG_PTR)pid;
	info.ImageName.Length = 0;
	info.ImageName.MaximumLength = sizeof(stack_buf) - sizeof(WCHAR);
	info.ImageName.Buffer = stack_buf;

	status = NtQuerySystemInformation(SystemProcessIdInformation, &info, sizeof(info), NULL);
	if (status == STATUS_INFO_LENGTH_MISMATCH && info.ImageName.MaximumLength)
	{
		size_t alloc_bytes = (size_t)info.ImageName.MaximumLength + sizeof(WCHAR);
		dyn_buf = malloc(alloc_bytes);
		if (!dyn_buf) return NULL;
		buf = dyn_buf;
		info.ImageName.Length = 0;
		info.ImageName.Buffer = dyn_buf;
		status = NtQuerySystemInformation(SystemProcessIdInformation, &info, sizeof(info), NULL);
	}
	if (NT_SUCCESS(status) && info.ImageName.Buffer == buf &&
		info.ImageName.Length > 0 && info.ImageName.Length <= info.ImageName.MaximumLength &&
		(info.ImageName.Length % sizeof(WCHAR)) == 0)
	{
		buf[info.ImageName.Length / sizeof(WCHAR)] = 0;
		name = process_name_from_wide(buf);
	}
	free(dyn_buf);
	return name;
}



// network byte order !
char *app_process_for_conn(uint8_t l3proto, uint8_t l4proto, const void *src_addr, const void *dst_addr, uint16_t src_port, uint16_t dst_port)
{
	DWORD Pid = 0;
	switch (l3proto)
	{
	case IPPROTO_IP:
		switch (l4proto)
		{
		case IPPROTO_TCP:
			Pid = app_process_for_conn_tcp4(l3proto, l4proto, *(const PDWORD)src_addr, *(const PDWORD)dst_addr, src_port, dst_port);
			break;
		case IPPROTO_UDP:
			Pid = app_process_for_conn_udp4(l3proto, l4proto, *(const PDWORD)src_addr, *(const PDWORD)dst_addr, src_port, dst_port);
			break;
		}
		break;
	case IPPROTO_IPV6:
		switch (l4proto)
		{
		case IPPROTO_TCP:
			Pid = app_process_for_conn_tcp6(l3proto, l4proto, src_addr, dst_addr, src_port, dst_port);
			break;
		case IPPROTO_UDP:
			Pid = app_process_for_conn_udp6(l3proto, l4proto, src_addr, dst_addr, src_port, dst_port);
			break;
		}
		break;
	}
	return Pid ? process_name_for_pid(Pid) : NULL;
}


void app_cleanup(void)
{
	ClearLocalIpCache();
}

#else

char *app_process_for_conn(uint8_t l3proto, uint8_t l4proto, const void *src_addr, const void *dst_addr, uint16_t src_port, uint16_t dst_port)
{
	// not implemented
	return NULL;
}
void app_cleanup(void)
{
	// not implemented
}


#endif


#endif
