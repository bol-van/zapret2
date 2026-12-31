--[[

Sample linear list tester - analog of blockcheck2 custom test.
If you want your own list tester - copy this file to your_name.lua and replace stratos with your own.
Then use
interactive : "TEST=your_name /opt/zapret2/luacheck.sh"
batch       : "TEST=your_name FUNC=batch /opt/zapret2/luacheck.sh"

]]

-- strategy definition can be in separate lua file (like config)
-- each strategy element is pktws non-system arg (only actions: no --qnum, --uid, --wf-tcp-out, ...)
-- space separation will not work : {"--payload=http_req --lua-desync=http_hostcase"} IS WRONG !
local stratos=
{
 http={
  {"--payload=http_req","--lua-desync=http_hostcase"},
  {"--payload=http_req","--lua-desync=http_methodeol"},
  {"--payload=http_req","--lua-desync=fake:blob=fake_default_http:tcp_ts=-1000"}
 },
 https_12={
  {"--payload=tls_client_hello","--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000"},
  {"--payload=tls_client_hello","--lua-desync=fake:blob=0x00000000:tcp_md5:repeats=1",
   "--lua-desync=fake:blob=fake_default_tls:tcp_md5:tls_mod=rnd,dupsid:repeats=1","--lua-desync=multisplit:pos=2"}
 },
 https_13={
  {"--payload=tls_client_hello","--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000"},
  {"--payload=tls_client_hello","--lua-desync=tcpseg:pos=0,-1:seqovl=1","--lua-desync=drop"},
  {"--payload=tls_client_hello",
   "--lua-desync=luaexec:code=desync.pat=tls_mod(fake_default_tls, 'rnd,rndsni,dupsid,padencap',desync.reasm_data)",
   "--lua-desync=tcpseg:pos=0,-1:seqovl=#pat:seqovl_pattern=pat","--lua-desync=drop"}
 },
 http3={
  {"--payload=quic_initial","--lua-desync=fake:blob=fake_default_quic:repeats=11"},
  {"--payload=quic_initial","--lua-desync=send:ipfrag","--lua-desync=drop"}
 }
}


local function batch()
	luacheck_blockcheck_list(stratos, blockcheck_vars())
end
local function interactive()
	print()
	luacheck_blockcheck_list(stratos, blockcheck_vars_interactive())
	checker_final_pause()
end

return {batch = batch, interactive = interactive}
