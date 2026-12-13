#include "hello.h"
#include <string.h>

struct span
{
	const uint8_t *p;
	size_t n;
};

static bool take(struct span *s, size_t len, struct span *out)
{
	if (len > s->n) return false;
	if (out) *out = (struct span){s->p, len};
	s->p += len;
	s->n -= len;
	return true;
}

static unsigned be16(const uint8_t *p)
{
	return (p[0] << 8) | p[1];
}

static bool vector(struct span *s, struct span *out)
{
	struct span size;
	return take(s, 2, &size) && take(s, be16(size.p), out);
}

// Reject ambiguous names. No address is ever resolved from this value.
static bool server_name(struct span ext, char *host)
{
	struct span names, name;
	if (!vector(&ext, &names) || ext.n || !names.n || *names.p != 0 ||
	    !take(&names, 1, NULL) || !vector(&names, &name) || names.n ||
	    !name.n || name.n > 253) return false;

	size_t label = 0;
	for (size_t i = 0; i < name.n; i++)
	{
		uint8_t c = name.p[i];
		if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
		if (c == '.')
		{
			if (!label || host[i-1] == '-') return false;
			label = 0;
		}
		else
		{
			if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			      (c == '-' && label))) return false;
			if (++label > 63) return false;
		}
		host[i] = (char)c;
	}
	host[name.n] = 0;
	return label && host[name.n-1] != '-';
}

bool retry_server_name(const uint8_t *buf, size_t len, char host[254])
{
	struct span s = {buf, len}, h, suites, compression, exts, body;
	if (!take(&s, 4, &h) || h.p[0] != 1 || h.p[1] ||
	    be16(h.p+2) != s.n) return false;
	// legacy_version, random, session_id, cipher_suites, compression_methods
	if (!take(&s, 34, &h) || h.p[0] != 3 || !s.n || *s.p > 32 ||
	    !take(&s, 1 + *s.p, NULL) || !vector(&s, &suites) || !suites.n ||
	    suites.n % 2 || !s.n || !*s.p || !take(&s, 1 + *s.p, &compression) ||
	    !memchr(compression.p+1, 0, compression.n-1) ||
	    !vector(&s, &exts) || s.n) return false;

	bool match = false;
	while (exts.n)
	{
		if (!take(&exts, 2, &h) || !vector(&exts, &body)) return false;
		switch (be16(h.p))
		{
			case 0:
				if (match || !server_name(body, host)) return false;
				match = true;
				break;
			case 42:     // early_data
			case 0xfe0d: // encrypted_client_hello, including GREASE
				return false;
		}
	}
	return match;
}
