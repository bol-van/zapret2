// One process per accepted stream, supplied by inetd or an equivalent supervisor.
#include "hello.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/netfilter_ipv4.h>
#endif
#include <lua.h>
#include <lauxlib.h>
#include <lualib.h>

enum { CLIENT = 0, MAX_RETRIES = 7, MAX_RECORD = 16384, TIMEOUT = 10000 };

static int64_t now_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts)) exit(1);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

// 0 denotes a timeout. Errors are terminal and never authorize a retry.
static int ready(int fd, short events, int64_t deadline)
{
	struct pollfd p = {fd, events, 0};
	for (;;)
	{
		int64_t left = deadline - now_ms();
		if (left <= 0) return 0;
		int rc = poll(&p, 1, (int)left);
		if (rc < 0 && errno == EINTR) continue;
		return rc;
	}
}

static bool nonblock(int fd)
{
	int flags = fcntl(fd, F_GETFL);
	return flags >= 0 && !fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static bool again(void)
{
	return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK;
}

static bool transfer(int fd, uint8_t *p, size_t n, bool writing, int64_t end)
{
	while (n)
	{
		if (ready(fd, writing ? POLLOUT : POLLIN, end) <= 0) return false;
		ssize_t used = writing ? write(fd, p, n) : read(fd, p, n);
		if (used < 0 && again()) continue;
		if (used <= 0) return false;
		p += used;
		n -= (size_t)used;
	}
	return true;
}

// Keep bytes following the first record in the client socket. They must
// never be submitted to a second upstream, including when reads coalesce.
static size_t read_prefix(uint8_t *p, char *host)
{
	int64_t end = now_ms() + TIMEOUT;
	if (!transfer(CLIENT, p, 1, false, end)) return 0;
	if (p[0] != 22) return 1;
	if (!transfer(CLIENT, p+1, 4, false, end)) return 0;
	size_t len = ((size_t)p[3] << 8) | p[4];
	if (p[1] != 3 || p[2] > 3 || !len || len > MAX_RECORD) return 5;
	if (!transfer(CLIENT, p+5, len, false, end)) return 0;
	if (!retry_server_name(p+5, len, host)) host[0] = 0;
	return 5 + len;
}

static int schedule(lua_State *L, const char *path, const char *host, int *ms)
{
	luaL_openlibs(L);
	if (luaL_loadfile(L, path) || lua_pcall(L, 0, 1, 0) || !lua_isfunction(L, -1)) return -1;
	lua_pushstring(L, host);
	if (lua_pcall(L, 1, 1, 0)) return -1;
	if (lua_isnil(L, -1)) return 0;
	if (!lua_istable(L, -1)) return -1;
	int total = 0;
	for (int i = 0; i <= MAX_RETRIES; i++)
	{
		lua_rawgeti(L, -1, i+1);
		if (lua_isnil(L, -1)) return i;
		if (i == MAX_RETRIES || lua_type(L, -1) != LUA_TNUMBER) return -1;
		lua_Number n = lua_tonumber(L, -1);
		lua_pop(L, 1);
		if (!(n >= 100 && n <= 3000) || (int)n != n) return -1;
		ms[i] = (int)n;
		total += ms[i];
		if (total > TIMEOUT) return -1;
	}
	return -1;
}

static int dial(const struct sockaddr_in *addr, uint32_t mark, int64_t end)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return -1;
	if (!nonblock(fd)) goto fail;
#ifdef __linux__
	if (mark && setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark))) goto fail;
#else
	(void)mark;
#endif
	if (!connect(fd, (const struct sockaddr *)addr, sizeof(*addr))) return fd;
	if (errno == EINPROGRESS && ready(fd, POLLOUT, end) > 0)
	{
		int err;
		socklen_t len = sizeof(err);
		if (!getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) && !err) return fd;
	}
fail:
	close(fd);
	return -1;
}

struct pipebuf
{
	uint8_t bytes[16384];
	size_t pos, size;
	bool eof;
};

static int relay(int server)
{
	struct pollfd p[2] = {{CLIENT,0,0},{server,0,0}};
	struct pipebuf b[2] = {0};
	while (!b[0].eof || !b[1].eof)
	{
		for (int i = 0; i < 2; i++)
		{
			p[i].events = (!b[i].size && !b[i].eof ? POLLIN : 0) |
			              (b[1-i].size ? POLLOUT : 0);
			p[i].fd = p[i].events ? (i ? server : CLIENT) : -1;
		}
		if (poll(p, 2, -1) < 0)
		{
			if (errno == EINTR) continue;
			return 1;
		}
		for (int i = 0; i < 2; i++)
		{
			if (p[i].revents & (POLLERR | POLLNVAL)) return 1;
			struct pipebuf *out = &b[1-i];
			if (out->size && (p[i].revents & (POLLOUT | POLLHUP)))
			{
				ssize_t n = write(p[i].fd, out->bytes+out->pos, out->size);
				if (n < 0 && again()) continue;
				if (n <= 0) return 1;
				out->pos += n;
				out->size -= n;
			}
			if (!b[i].size && !b[i].eof && (p[i].revents & (POLLIN | POLLHUP)))
			{
				ssize_t n = read(p[i].fd, b[i].bytes, sizeof(b[i].bytes));
				if (n < 0 && again()) continue;
				if (n < 0) return 1;
				if (!n)
				{
					b[i].eof = true;
					shutdown(i ? CLIENT : server, SHUT_WR);
				}
				b[i].pos = 0;
				b[i].size = n;
			}
		}
	}
	return 0;
}

static bool number(const char *s, unsigned long max, unsigned long *out)
{
	char *tail;
	errno = 0;
	if (!*s || *s == '-') return false;
	*out = strtoul(s, &tail, 0);
	return !errno && !*tail && *out <= max;
}

static bool destination(int argc, char **argv, struct sockaddr_in *dst, uint32_t *mark)
{
	unsigned long port, value = 0;
	if (argc < 4 || argc > 5 || !number(argv[3], 65535, &port) || !port) return false;
#ifdef __linux__
	if (argc == 5 && !number(argv[4], UINT32_MAX, &value)) return false;
	*mark = value;
	if (!strcmp(argv[2], "original"))
	{
		struct sockaddr_in here;
		socklen_t len = sizeof(here);
		if (getsockname(CLIENT, (struct sockaddr *)&here, &len) ||
		    len != sizeof(here) || here.sin_family != AF_INET || here.sin_port == htons(port)) return false;
		len = sizeof(*dst);
		return !getsockopt(CLIENT, SOL_IP, SO_ORIGINAL_DST, dst, &len) &&
		       len == sizeof(*dst) && dst->sin_family == AF_INET && dst->sin_port == htons(port);
	}
#else
	if (argc == 5) return false;
	*mark = value;
#endif
	dst->sin_family = AF_INET;
	dst->sin_port = htons(port);
	return inet_pton(AF_INET, argv[2], &dst->sin_addr) == 1;
}

int main(int argc, char **argv)
{
	struct sockaddr_in dst = {0};
	uint32_t mark;
	if (!destination(argc, argv, &dst, &mark))
	{
		fprintf(stderr, "usage: tlsretry policy.lua IPv4 PORT (Linux also supports original and an optional mark)\n");
		return 2;
	}
	signal(SIGPIPE, SIG_IGN);
	if (!nonblock(CLIENT)) return 1;
	uint8_t prefix[MAX_RECORD+5];
	char host[254] = {0};
	size_t len = read_prefix(prefix, host);
	if (!len) return 1;
	int delays[MAX_RETRIES], count = 0;
	if (host[0])
	{
		lua_State *L = luaL_newstate();
		if (L)
		{
			count = schedule(L, argv[1], host, delays);
			lua_close(L);
			if (count < 0) count = 0;
		}
	}
	for (int i = 0; ; i++)
	{
		int64_t end = now_ms() + TIMEOUT;
		int fd = dial(&dst, mark, end);
		if (fd < 0) return 1;
		if (!transfer(fd, prefix, len, true, end)) { close(fd); return 1; }
		// Once readable (including a TLS alert or EOF), commit to this socket.
		// The last attempt always becomes a normal bidirectional relay.
		if (i == count || ready(fd, POLLIN, now_ms() + delays[i]) != 0)
		{
			int rc = relay(fd);
			close(fd);
			return rc;
		}
		close(fd);
	}
}
