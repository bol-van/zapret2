# tlsretry

Optional IPv4 TCP relay for a narrow failure mode. A server accepts the
connection, the client sends a complete TLS ClientHello, and the server
sends no bytes. A new connection to the same address may succeed.

This helper owns the upstream socket. It runs outside the single-threaded
nfqws2 packet loop. The top-level build, packet strategies, firewall and
startup scripts are unchanged.

## Build and test

Use LuaJIT or a Lua development package and pkg-config. From this directory
run one of the following builds.

    make
    make LUA_PKG=lua5.4

For cross builds, pass LUA_CFLAGS and LUA_LIB for the target. Run
`make check` with Python 3, OpenSSL with `req -addext` support and the
built executable. Tests use loopback sockets and an ephemeral certificate.
No root privileges or external services are required for the tests.

## Interface

The supervisor passes a connected, full-duplex stream on file descriptor
0, as in inetd stream/nowait mode. Each process handles one client. Use a
separate diagnostic stream for stderr. This program does not bind a port.

    tlsretry POLICY.lua IPV4 PORT
    tlsretry POLICY.lua original PORT [MARK]

The first form connects to a fixed numeric IPv4 endpoint. On Linux, the
second form obtains the pre-redirect IPv4 destination with SO_ORIGINAL_DST.
Its port must match PORT and differ from the local listener port. Linux
also accepts an optional socket mark on either form. The kernel may require
additional privileges to set SO_MARK. The server name never selects a
destination IP.

Use only for explicitly selected, client-first TLS traffic. Restrict ingress
to trusted clients. Exclude the relay's own outgoing connections from any
redirection to prevent loops. Limit concurrent children and idle lifetime
in the supervisor. Run with the least privileges the deployment requires.

## Policy and retry boundary

The trusted local Lua file returns a function taking the lower-case SNI.
The function returns a dense array of first-response timeouts in
milliseconds. For example, `{500, 500}` permits two retries after the
initial connection. The last connection relays normally with no retry
timer. Each timeout must be an integer from 100 to 3000, with at most seven
timeouts and at most 10000 ms in total. The budget excludes dialing and
writing. The sample policy uses a reserved example domain. Use a narrow
allowlist. Lua code runs with the helper's privileges.

Only a single complete ClientHello occupying one TLS record is eligible.
The helper checks the record and handshake framing, extension lengths and
host name. It does not validate the full TLS protocol. Missing or ambiguous
SNI, early_data, encrypted_client_hello (including GREASE), multi-record
hellos and policy errors disable retries. A timeout while reading an
incomplete first record closes the stream.

For eligible hosts, the helper holds all later bytes in the client socket
until the first upstream read event or the last attempt. A readable socket,
including an alert or EOF, ends retry selection. A dial or write error ends
the connection. Only silence after writing the first record can trigger a
new connection. The endpoint still performs TLS and verifies its peer.

Replaying a ClientHello can add server work and extra connections. The
helper cannot recover an established stream, retry HTTP requests, process
QUIC, or distinguish network loss from a slow server. Start with a single
retry and measure its effect before increasing the budget.
