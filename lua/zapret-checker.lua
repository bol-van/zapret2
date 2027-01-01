--[[

Lua based strategy tester. Replacement for blockcheck2.sh shell script.

It supports Linux (nftables only), FreeBSD and CYGWIN.
Uses --interpreter mode of pktws itself and does not require shell scripts.
Requires curl with --connect-to, --tls-max options and fractional --max-time support.
Older mbedtls curls do not support --tls-max. New mbedtls, OpenSSL, LibreSSL and schannel (no QUIC !) are OK.
Very old curls only take integer --max-time.

This file contains only basic tester engine code.
Specific tests (standard, custom, ...) are separate lua files.

Example commands :

/opt/zapret2/nfq2/nfqws2 --interpreter --lua-init=@/opt/zapret2/lua/zapret-lib.lua --lua-init=@/opt/zapret2/lua/zapret-checker.lua --lua-init="luacheck('/opt/zapret2/lua/checker/example.lua','interactive')"
/opt/zapret2/nfq2/nfqws2 --interpreter --lua-init=@/opt/zapret2/lua/zapret-lib.lua --lua-init=@/opt/zapret2/lua/zapret-checker.lua --lua-init="luacheck('/opt/zapret2/lua/checker/example.lua','batch')"
/opt/zapret2/nfq2/nfqws2 --interpreter --lua-init=@/opt/zapret2/lua/zapret-lib.lua --lua-init=@/opt/zapret2/lua/zapret-checker.lua --lua-init="luacheck('/opt/zapret2/lua/checker/standard.lua','interactive')"
/opt/zapret2/nfq2/nfqws2 --interpreter --lua-init=@/opt/zapret2/lua/zapret-lib.lua --lua-init=@/opt/zapret2/lua/zapret-checker.lua --lua-init="luacheck('/opt/zapret2/lua/checker/standard.lua','batch')"

INTERPRETER MODE ONLY OR WILL NOT WORK  !

CYGWIN often fails to fork. partially fixed by retry. if not enough apply fix.
fix disables ASLR and decreases code security. good to unfix outside of luacheck.
fix: powershell "Set-ProcessMitigation -Name winws2.exe -Disable ForceRelocateImages, BottomUp"
unfix: reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\winws2.exe" /f

]]

-- can be used in test modules
if not CHECKER then -- once
	-- overridable config that remains unchanged during all tests
	CHECKER = {
		-- pktws bringup wait in sec. on fast systems can be decreased to something like 0.01-0.02
		PKTWS_UID=os.getenv("PKTWS_UID") or "1:3003",

		QNUM=os.getenv("QNUM") or (50000 + getpid()%14000),
		DESYNC_MARK=tonumber(os.getenv("DESYNC_MARK")) or 0x10000000,
		NFT_TABLE="luacheck-"..getpid(),

		IPFW_RULE_NUM=os.getenv("IPFW_RULE_NUM") or (1000+getpid()%14000),
		IPFW_DIVERT_PORT=os.getenv("IPFW_DIVERT_PORT") or (50000 + getpid()%14000),

		USER_AGENT=os.getenv("USER_AGENT") or "Mozilla",
		CURL_CMD=os.getenv("CURL_CMD")=="1",
		CURL=os.getenv("CURL") or "curl",
		-- in sec
		CURL_MAX_TIME=os.getenv("CURL_MAX_TIME") or "1.5",
		CURL_OPT=tokenize(os.getenv("CURL_OPT")) or {},

		SIMULATE=os.getenv("SIMULATE")=="1",
		SIM_SUCCESS_RATE=tonumber(os.getenv("SIM_SUCCESS_RATE")) or 10,

		-- tester knows nothing about TLS version. it's determined only by curl options.
		-- options can depend on curl version. curl linked with old mbedTLS does not support --tls-max and will fail
		TLS12_MOD={"--tlsv1.2","--tls-max","1.2"},
		TLS13_MOD={"--tlsv1.3","--tls-max","1.3"},
		HTTP3_MOD={"--http3-only"},

		ANSI = {
			RESET="\27[0m",
			BOLD="\27[1m", UL="\27[4m", BOLD_UL="\27[1;4m",
			BLACK="\27[0;30m", BLACK_BOLD="\27[1;30m", BLACK_UL="\27[4;30m",
			RED="\27[0;31m", RED_BOLD="\27[1;31m", RED_UL="\27[4;31m",
			GREEN="\27[0;32m", GREEN_BOLD="\27[1;32m", GREEN_UL="\27[4;32m",
			YELLOW="\27[0;33m", YELLOW_BOLD="\27[1;33m", YELLOW_UL="\27[4;33m",
			BLUE="\27[0;34m", BLUE_BOLD="\27[1;34m", BLUE_UL="\27[4;34m",
			MAGENTA="\27[0;35m", MAGENTA_BOLD="\27[1;35m", MAGENTA_UL="\27[4;35m",
			CYAN="\27[0;36m", CYAN_BOLD="\27[1;36m", CYAN_UL="\27[4;36m", 
			WHITE="\27[0;37m", WHITE_BOLD="\27[1;37m", WHITE_UL="\27[4;37m"
		},

		DOH_TIMEOUT = 5,
		DOH="x", -- none
		-- only for selection in interactive mode, they are not used automatically
		DOH_SERVERS = tokenize(os.getenv("DOH_SERVERS")) or {
			"https://cloudflare-dns.com/dns-query",
			"https://dns.google/dns-query",
			"https://dns.quad9.net/dns-query",
			"https://dns.adguard.com/dns-query",
			"https://common.dot.dns.yandex.net/dns-query"
		}
	}
	if os.getenv("NO_COLOR") then
		for k,v in pairs(CHECKER.ANSI) do
			CHECKER.ANSI[k]=""
		end
	end
end

local posix_sys_wait = require "posix.sys.wait"
local posix_sys_stat = require "posix.sys.stat"
local posix_unistd = require "posix.unistd"
local posix_fcntl = require "posix.fcntl"
local posix_stdio = require "posix.stdio"
local posix_stdlib = require "posix.stdlib"
local posix_libgen = require "posix.libgen"
local posix_signal = require "posix.signal"
local posix_glob = require "posix.glob"
local posix_termio = require "posix.termio"

-- lua exit guard timer. if something goes wrong it fill not let pktws run in the background indefinitely
local GUARDED="--lua-init=timer_set('exit_guard',function(name,data) io.stderr:write('exit_guard\\n'); os.exit(3000); end,20000,true)"
local MDIG = os.getenv("MDIG")
local LUADIR = os.getenv("LUADIR")
local UNAME, UNAME_ALL, LUABASE
local WIN_L3PROTO, WIN_L4PROTO, WIN_PORT, WIN_IP_FILTER
local MDIG_CACHE={}
local TMPDIR, CURL_HDR_FILE
local PROCESS_GROUP_ID


function process_wait_all()
	while (posix_sys_wait.wait()) do end
end
function process_kill_wait(pid, signal)
	posix_signal.kill(pid, signal)
	posix_sys_wait.wait(pid);
end
function kill_all_children(signal)
	if PROCESS_GROUP_ID then
		posix_signal.killpg(PROCESS_GROUP_ID, signal)
	end
end
function wait_all_children()
	if PROCESS_GROUP_ID then
		posix_sys_wait.wait(-PROCESS_GROUP_ID)
	end
end

-- read everything in posix fd and return as a string
function fd_readall(fd, chunk_size)
	local data = {}
	local i=1
	local errmsg, err

	if not chunk_size then chunk_size=0x10000 end -- 64K by default

	while true do
		data[i], errmsg, err = posix_unistd.read(fd, chunk_size)
		if not data[i] then
			return nil, errmsg, err
		elseif #data[i]==0 then
			return table.concat(data)
		end
		i=i+1
	end
end

-- unistd.pipe wrapper. returns lua file objects instead of raw fd
function luapipe()
	local r,w,err = posix_unistd.pipe()
	if not r then
		return nil,w,err
	end
	posix_fcntl.fcntl(r, posix_fcntl.F_SETFD, posix_fcntl.FD_CLOEXEC)
	posix_fcntl.fcntl(w, posix_fcntl.F_SETFD, posix_fcntl.FD_CLOEXEC)
	local r_f, errmsg, err = posix_stdio.fdopen(r, "r")
	if not r_f then
		posix_unistd.close(r)
		posix_unistd.close(w)
		return nil,errmsg,err
	end
	local w_f, errmsg, err = posix_stdio.fdopen(w, "w")
	if not w_f then
		r_f:close()
		posix_unistd.close(w)
		return nil,errmsg,err
	end
	return r_f,w_f
end

PROCESS_STD_NULL=1
PROCESS_STD_REDIRECT=2
-- stdout, stderr, stdin take nil (inherit parent fd), PROCESS_STD_NULL, PROCESS_STD_REDIRECT or lua io.file handle (auto closed after return)
-- return {pid, stdout, stderr, stdin} if success. std* are io.file handles
-- stdout,stderr,stderr available only if mode = PROCESS_STD_REDIRECT
-- return {errcode, errmsg} if failed
-- special exit code 127 if exec failed. can read exec errmsg from stderr if redirected
local function process_execute_real(exe, arg, stdout, stderr, stdin, no_tty)
	local argv, pid, errmsg, err, nothing
	local stdout_r, stdout_w, stderr_r, stderr_w, stdin_r, stdin_w

	if stdout==PROCESS_STD_REDIRECT then
		stdout_r,stdout_w,err = posix_unistd.pipe()
		if not stdout_r then
			errmsg = stdout_w
			goto err
		end
	end
	if stderr==PROCESS_STD_REDIRECT then
		stderr_r,stderr_w,err = posix_unistd.pipe()
		if not stderr_r then
			errmsg = stderr_w
			goto err
		end
	end
	if stdin==PROCESS_STD_REDIRECT then
		stdin_r,stdin_w,err = posix_unistd.pipe()
		if not stdin_r then
			errmsg = stdin_w
			goto err
		end
	end

	argv = arg or {}
	argv[0] = exe
	collectgarbage("collect") -- minimize process memory size (important in CYGWIN)
	pid, errmsg, err = posix_unistd.fork()
	if pid == nil then
		goto err
	elseif pid == 0 then
		if no_tty then
			posix_unistd.setpid('s')
		elseif not PROCESS_GROUP_ID or not posix_unistd.setpid("p", 0, PROCESS_GROUP_ID) then
			-- group died. renew group id
			posix_unistd.setpid("p", 0, 0)
		end

		if io.type(stdout) == "file" then
			local fd = posix_stdio.fileno(stdout)
			if fd ~= posix_unistd.STDOUT_FILENO then
				posix_unistd.dup2(fd, posix_unistd.STDOUT_FILENO)
				stdout:close()
			end
		elseif stdout_r then
			posix_unistd.close(stdout_r)
			posix_unistd.dup2(stdout_w, posix_unistd.STDOUT_FILENO)
			posix_unistd.close(stdout_w)
		elseif stdout==PROCESS_STD_NULL then
			local fd = posix_fcntl.open("/dev/null",posix_fcntl.O_WRONLY)
			if fd then
				posix_unistd.dup2(fd, posix_unistd.STDOUT_FILENO)
				posix_unistd.close(fd)
			end
		end
		if io.type(stderr) == "file" then
			local fd = posix_stdio.fileno(stderr)
			if fd ~= posix_unistd.STDERR_FILENO then
				posix_unistd.dup2(fd, posix_unistd.STDERR_FILENO)
				stderr:close()
			end
		elseif stderr_r then
			posix_unistd.close(stderr_r)
			posix_unistd.dup2(stderr_w, posix_unistd.STDERR_FILENO)
			posix_unistd.close(stderr_w)
		elseif stderr==PROCESS_STD_NULL then
			local fd = posix_fcntl.open("/dev/null",posix_fcntl.O_WRONLY)
			if fd then
				posix_unistd.dup2(fd, posix_unistd.STDERR_FILENO)
				posix_unistd.close(fd)
			end
		end
		if io.type(stdin) == "file" then
			local fd = posix_stdio.fileno(stdin)
			if fd ~= posix_unistd.STDIN_FILENO then
				posix_unistd.dup2(fd, posix_unistd.STDIN_FILENO)
				stdin:close()
			end
		elseif stdin_w then
			posix_unistd.close(stdin_w)
			posix_unistd.dup2(stdin_r, posix_unistd.STDIN_FILENO)
			posix_unistd.close(stdin_r)
		elseif stdin==PROCESS_STD_NULL then
			local fd = posix_fcntl.open("/dev/null",posix_fcntl.O_RDONLY)
			if fd then
				posix_unistd.dup2(fd, posix_unistd.STDIN_FILENO)
				posix_unistd.close(fd)
			end
		end

		nothing, errmsg, err = posix_unistd.execp(exe, argv)
		posix_unistd.write(posix_unistd.STDERR_FILENO, errmsg.."\n")
		posix_unistd._exit(127)
	else
		if not no_tty then
			if not PROCESS_GROUP_ID then PROCESS_GROUP_ID=pid end
			if not posix_unistd.setpid("p", pid, PROCESS_GROUP_ID) then
				-- group died. renew group id
				PROCESS_GROUP_ID=pid
			end
		end

		local stdout_f, stderr_f
		if stdout_r then
			stdout_f, errmsg, err = posix_stdio.fdopen(stdout_r, "r")
			if not stdout_f then goto err end
			stdout_r = nil -- fd ownership transferred to lua object
		end
		if stderr_r then
			stderr_f, errmsg, err = posix_stdio.fdopen(stderr_r, "r")
			if not stderr_f then goto err end
			stderr_r = nil -- fd ownership transferred to lua object
		end
		if stdin_w then
			stdin_f, errmsg, err = posix_stdio.fdopen(stdin_w, "w")
			if not stdin_f then goto err end
			stdin_w = nil
		end

		if stdout_w then posix_unistd.close(stdout_w) end
		if stderr_w then posix_unistd.close(stderr_w) end
		if stdin_r then posix_unistd.close(stdin_r) end

		for k,f in pairs({stdout,stderr,stdin}) do
			if io.type(f) == "file" then
				f:close()
			end
		end

		return { pid = pid, stdout = stdout_f, stderr = stderr_f, stdin = stdin_f }
	end

::err::
	for k,f in pairs({stdout_f, stderr_f, stdin_f}) do
		if io.type(f)=='file' then f:close() end
	end
	for k,fd in pairs({stdout_r,stdout_w,stderr_r,stderr_w,stdin_r,stdin_w}) do
		if fd then posix_unistd.close(fd) end
	end
	for k,f in pairs({stdout,stderr,stdin}) do
		if io.type(f) == "file" then
			f:close()
		end
	end
	return { errmsg = errmsg, errcode = err }
end
-- cygwin failed fork fixer. it often helps if fork fails but it can't help if exec fails
-- fork fails more often than exec
function process_execute(...)
	local p, tries
	tries=0
	repeat
		p = process_execute_real(...)
		tries = tries + 1
	until UNAME~="CYGWIN" or p.pid or p.errcode~=11 or tries>5 -- fix cygwin failed fork
	return p
end
function process_execute_wait(...)
	local p = process_execute(...)
	if p.pid then
		local pid,r2,r3 = posix_sys_wait.wait(p.pid)
		if pid then
			p.status = r2
			p.exit_code = r3
		else
			p.wait_errmsg = r2
			p.wait_errcode = r3
		end
	end
	return p
end
local function process_wait_success(pid,failcode,program)
	local pid,r2,r3 = posix_sys_wait.wait(pid)
	if not pid then
		return nil, r3, r2
	elseif r3==127 then
		return nil, failcode, program.." exec error"
	elseif r3~=0 then
		return nil, failcode, program.." returned error code : "..r3
	end
	return true
end
-- creates process and feeds something to stdin
-- returns error code if success
-- or nil, errcode, errmsg
function process_std_script(exe, arg, script, stdout, stderr, no_tty)
	local p = process_execute(exe, arg, stdout, stderr, PROCESS_STD_REDIRECT, no_tty)
	if not p.pid then
		return nil, p.errcode, p.errmsg
	end
	p.stdin:write(script)
	p.stdin:close()

	local pid,r2,r3 = posix_sys_wait.wait(pid)
	if not pid then
		return nil, r3, r2
	end
	return r3
end

local function mdig_wait(pid)
	return process_wait_success(pid,"dig_failed","mdig")
end

local function mdig_result(l3proto, host, p)
	local out = p.stdout:read("*a")
	p.stdout:close()

	local ips = {}
	for line in out:gmatch("([^\r\n]*)\r?\n?") do
		if #line>0 then
			table.insert(ips, line)
		end
	end

	local pid,errcode,errmsg = mdig_wait(p.pid)
	if not pid then
		return nil, errcode, errmsg
	end

	if #ips==0 then
		return nil, "unresolvable", "no ipv"..l3proto.." address for "..host
	end

	return ips
end
-- l3proto=4|6
-- return nil, errcode (number or string), errmsg  if failed
function mdig_resolve(l3proto, host)
	local p = process_execute(MDIG, {"--family="..l3proto}, PROCESS_STD_REDIRECT, nil, PROCESS_STD_REDIRECT)
	if not p.pid then return nil, p.errcode, p.errmsg end
	p.stdin:write(host,"\n")
	p.stdin:close()
	return mdig_result(l3proto, host, p)
end
-- l3proto=4|6
-- return nil, errcode (number or string), errmsg  if failed
function mdig_resolve_doh(l3proto, host, doh)
	-- mdig --family=6 --dns-make-query=rutracker.org | curl --data-binary @- -H "Content-Type: application/dns-message" https://cloudflare-dns.com/dns-query | mdig --dns-parse-query
	if type(doh)~="string" or #doh==0 then
		return nil,"doh_failed","invalid doh server"
	end

	local res,errcode,errmsg,pmdig1,pmdig2,pcurl,p1_r,p1_w,p2_r,p2_w

	p1_r,p1_w,errcode = luapipe()
	if not p1_r then errmsg = p1_w; goto err end
	p2_r,p2_w,errcode = luapipe()
	if not p2_r then errmsg = p2_w; goto err end

	pmdig1 = process_execute(MDIG, {"--family="..l3proto,"--dns-make-query="..host}, p1_w, nil, nil)
	if not pmdig1.pid then errmsg = pmdig1.errmsg; errcode = pmdig1.errcode; goto err end
	pcurl = process_execute(CHECKER.CURL,
		{"-sS","--max-time",CHECKER.DOH_TIMEOUT,"--data-binary","@-","-H","Content-Type: application/dns-message",doh},
		p2_w, nil, p1_r)
	if not pcurl.pid then errmsg = pcurl.errmsg; errcode = pcurl.errcode; goto err end
	pmdig2 = process_execute(MDIG, {"--dns-parse-query"}, PROCESS_STD_REDIRECT, nil, p2_r)
	if not pmdig2.pid then errmsg = pmdig2.errmsg; errcode = pmdig2.errcode; goto err end

	res,errcode,errmsg = mdig_wait(pmdig1.pid)
	if not res then goto err end

	res,errcode,errmsg = process_wait_success(pcurl.pid,"curl_failed","curl")
	if not res then goto err end

	res,errcode,errmsg =  mdig_result(l3proto, host, pmdig2)
::ret::
	do return res,errcode,errmsg end
::err::
	for k,f in pairs({p1_r,p1_w,p2_r,p2_w}) do
		if type(f)=="file" then	f:close() end
	end
	if mdig2 and mdig2.stdout then
		mdig2.stdout:close()
	end
	for k,p in pairs({pmdig1,pcurl,pmdig2}) do
		if p and p.pid then
			process_kill_wait(p.pid,posix_signal.SIGKILL)
		end
	end
	goto ret
end
-- cached version of mdig_resolve. resolve only once then remember
function mdig_resolve_cached(l3proto, host, doh)
	if MDIG_CACHE[host] and MDIG_CACHE[host][l3proto] then
		return MDIG_CACHE[host][l3proto]
	end

	local ips,errcode,errmsg
	if doh and doh~="x" then
		ips,errcode,errmsg = mdig_resolve_doh(l3proto, host, doh)
	else
		ips,errcode,errmsg = mdig_resolve(l3proto, host)
	end

	if ips then
		if not MDIG_CACHE[host] then MDIG_CACHE[host]={} end
		MDIG_CACHE[host][l3proto] = ips
		return ips
	end
	return ips,errcode,errmsg
end

-- l3proto=4|6
-- l4proto=tcp|udp
-- return target table for curl_test
-- return nil, errcode (string), errmsg  if failed
function curl_prepare_target(l3proto, l4proto, url, curl_opt, doh)
	local dis = dissect_url(url)
	if not dis or not dis.domain or not dis.proto then
		return nil, "bad_url", "invalid URL : "..url
	end

	local target = {}
	if dis.port then
		target.port = dis.port
	elseif dis.proto=="http" then
		target.port = 80
	elseif dis.proto=="https" then
		target.port = 443
	else
		return nil, "bad_proto", "proto unsupported : "..dis_proto
	end

	local errcode,errmsg
	target.ips,errcode,errmsg = mdig_resolve_cached(l3proto,dis.domain,doh)
	if not target.ips then
		return nil,errcode,errmsg
	end

	target.l3proto = l3proto
	target.l4proto = l4proto
	target.domain = dis.domain
	target.proto = dis.proto
	target.url = url

	-- save some memory and cpu - do not copy arrays if not needed
	if #CHECKER.CURL_OPT==0 then
		target.curl_opt = curl_opt
	elseif not curl_opt or #curl_opt==0 then
		target.curl_opt = CHECKER.CURL_OPT
	else
		target.curl_opt = array_append(curl_opt, CHECKER.CURL_OPT)
	end

	return target
end
-- return {http_code, redirect_location, dpi_redirect}
local function parse_http_hdr(hdrfile, domain)
	local res = {}
	local f=io.open(hdrfile)
	if f then
		local hdr = f:read("*a")
		local hdis = http_dissect_reply(hdr)
		if hdis and (hdis.code==302 or hdis.code==307) then
			res.http_code = hdis.code
			local idx_loc = array_field_search(hdis.headers, "header_low", "location")
			if idx_loc then
				res.redirect_location = hdis.headers[idx_loc].value
				res.dpi_redirect = is_dpi_redirect(domain, res.redirect_location)
			end
		end
		f:close()
	end
	return res
end
-- return {http_code, redirect_location, dpi_redirect}
local function parse_http_hdr(hdr, domain)
	local res = {}
	if hdr then
		local hdis = http_dissect_reply(hdr)
		if hdis then
			res.http_code = hdis.code
			if hdis.code==302 or hdis.code==307 then
				local idx_loc = array_field_search(hdis.headers, "header_low", "location")
				if idx_loc then
					res.redirect_location = hdis.headers[idx_loc].value
					res.dpi_redirect = is_dpi_redirect(domain, res.redirect_location)
				end
			end
		end
	end
	return res
end
local function parse_http_hdr_file(hdrfile, domain)
	local f = io.open(hdrfile,"r")
	if not f then return {} end
	local hdr = f:read("*a")
	f:close()
	return parse_http_hdr(hdr,domain)
end

-- start test process for a single target
-- returns {pid, hdrfile, target} if success
-- returns {errcode, errmsg} if failed
function curl_test_start(target)
	local ip = target.ips[math.random(1,#target.ips)]
	local opt = {
		"-sSA",CHECKER.USER_AGENT,
		"--max-time",CHECKER.CURL_MAX_TIME,
		"--connect-to","::["..ip.."]:"..target.port}

	local hdrfile
	if target.proto=="http" then
		hdrfile = CURL_HDR_FILE.."-"..math.random(0,0xFFFFFFFF)
		opt = array_append(opt,"-D",hdrfile)
	end

	opt = array_append(opt, target.curl_opt or {}, target.url)

	if CHECKER.CURL_CMD then
		print(CHECKER.CURL.." "..make_separator_list(opt,' ','"'))
	end


	-- in CYGWIN we can't know if we launch native windows or cygwin curl
	-- "-o /dev/null" curl option will not work if it's windows curl
	local p = process_execute(CHECKER.CURL, opt, PROCESS_STD_NULL, PROCESS_STD_REDIRECT)
	if p.pid then
		p.hdrfile = hdrfile -- save hdrfile
		p.target = target
	end
	return p
end
-- takes p from curl_test_start
-- returns {curl_code, stderr, redirect_location, dpi_redirect} if success
-- returns {errcode, errmsg, stderr} if failed
function curl_test_wait(p)
	local pid,r2,r3 = posix_sys_wait.wait(p.pid)

	if not pid then
		return {errcode=r3, errmsg = r2}
	elseif r3==127 then
		local stderr = p.stderr:read("*a"):gsub("[\r\n]+$", "")
		return {errcode=r3, errmsg = CHECKER.CURL.." exec error : "..stderr}
	end

	local res = {}
	if p.hdrfile then
		res = parse_http_hdr_file(p.hdrfile, p.target.domain)
		posix_unistd.unlink(p.hdrfile)
	end

	res.stderr = p.stderr:read("*a"):gsub("[\r\n]+$", "") -- trim EOL
	p.stderr:close()
	res.curl_code=r3
	res.available = res.curl_code==0 and not res.dpi_redirect
	return res
end
-- start test and wait it's end
function curl_test(target)
	local p = curl_test_start(target)
	if not p.pid then return p end
	return curl_test_wait(p)
end


local function do_pktws(arg)
	if CHECKER.SIMULATE then
		return {pid=0}
	end

	local ready_r,ready_w,err = posix_unistd.pipe()
	if not ready_r then
		return {errmsg = ready_w, errcode = err}
	end
	posix_fcntl.fcntl(ready_r, posix_fcntl.F_SETFD, posix_fcntl.FD_CLOEXEC)
	local p = process_execute(os.getenv('EXE'), array_append("--ready-fd="..ready_w,arg), PROCESS_STD_NULL)
	posix_unistd.close(ready_w)
	if p.pid then
		posix_unistd.read(ready_r,32)
	end
	posix_unistd.close(ready_r)
	return p
end

-- run pktws in any supported os
local function do_os_pktws(arg)
	local allarg

	if UNAME=="CYGWIN" then
		allarg = array_append("--wf-l3=ipv"..WIN_L3PROTO,"--wf-"..WIN_L4PROTO.."-out="..WIN_PORT, "--wf-tcp-empty=1", WIN_IP_FILTER)
	elseif UNAME=="Linux" then
		allarg = {"--qnum="..CHECKER.QNUM, string.format("--fwmark=0x%08X",CHECKER.DESYNC_MARK),"--uid="..CHECKER.PKTWS_UID}
	elseif UNAME=="FreeBSD" or UNAME=="OpenBSD" then
		allarg = {"--port="..CHECKER.IPFW_DIVERT_PORT, "--uid="..CHECKER.PKTWS_UID}
	else
		error(CHECKER.ANSI.RED.."unsupported os"..CHECKER.ANSI.RESET)
	end

	allarg = array_append(allarg, LUABASE, GUARDED, arg)
	return do_pktws(allarg)
end

-- run pktws with arg-s
function pktws_up(arg)
	local p = do_os_pktws(arg)
	if not p.pid then
		return p
	end
	local pid,r2,r3 = posix_sys_wait.wait(p.pid, posix_sys_wait.WNOHANG)
	if not pid then
		return {errcode=r3, errmsg = r2}
	elseif pid==0 then
		-- it's still running
		return p
	elseif r3==127 then
		return {errcode=r3, errmsg = "pktws exec error"}
	else
		return {errcode=r3, errmsg = "pktws exited with code "..r3}
	end
end
local function pktws_down(pktws)
	if not CHECKER.SIMULATE and pktws and pktws.pid~=0 then
		process_kill_wait(pktws.pid, posix_signal.SIGKILL)
	end
end

local function nft_present()
	local p = process_execute_wait("nft", {"list","tables"}, PROCESS_STD_NULL, PROCESS_STD_NULL)
	return p.pid and p.exit_code==0
end
-- create nft table for target check
-- l3proto = 4|6
-- l4proto = tcp|udp
local function nft_scheme(l3proto, l4proto, port, ips)
	local p, ipv, icmp, ipf_s, ipf_d

	if tostring(l3proto)=="6" then
		ipv="ip6"
		icmp="icmpv6"
	else
		ipv="ip"
		icmp="icmp"
	end

	if ips then
		local iplist = table.concat(ips,',')
		ipf_s=string.format("%s saddr {%s}",ipv,iplist)
		ipf_d=string.format("%s daddr {%s}",ipv,iplist)
	else
		ipf_s=""
		ipf_d=""
	end

	local script1=string.format([[
table %s %s
delete table %s %s
table %s %s {
	chain postnat {
		type filter hook postrouting priority 102;
		%s dport %u mark and 0x%08X == 0 %s ct mark set ct mark or 0x%08X queue num %u
	}
	chain prenat {
		type filter hook prerouting priority -102;
		%s type time-exceeded ct mark and 0x%08X != 0 drop
		%s type time-exceeded ct state invalid drop
]],
ipv,CHECKER.NFT_TABLE,
ipv,CHECKER.NFT_TABLE,
ipv,CHECKER.NFT_TABLE,
l4proto,port,CHECKER.DESYNC_MARK,ipf_d,CHECKER.DESYNC_MARK,CHECKER.QNUM,
icmp,CHECKER.DESYNC_MARK,
icmp)

	local script2=""
	if l4proto=="tcp" then
		script2=string.format([[
		tcp sport %u tcp flags & (syn | ack) == (syn | ack) %s queue num %u
]],port,ipf_s,CHECKER.QNUM)
	end

	local script3=string.format([[
	}
	chain predefrag {
		type filter hook output priority -402;
		mark and 0x%08X !=0 notrack
	}
}]],
CHECKER.DESYNC_MARK,
CHECKER.DESYNC_MARK)

	script = table.concat({script1,script2,script3})
	return process_std_script("nft", {"-f","-"}, script) == 0
end
local function nft_scheme_del()
	local script=string.format([[
table ip %s
table ip6 %s
delete table ip %s
delete table ip6 %s
]], CHECKER.NFT_TABLE,CHECKER.NFT_TABLE,CHECKER.NFT_TABLE,CHECKER.NFT_TABLE)

	return process_std_script("nft", {"-f","-"}, script) == 0
end


local function ipt_present(l3proto)
	local p = process_execute_wait(CHECKER.IPTABLES[l3proto], {"-w","-t","filter","-L","-n"}, PROCESS_STD_NULL, PROCESS_STD_NULL)
	return p.pid and p.exit_code==0
end
local function ipt_supports_raw(l3proto)
	local p = process_execute_wait(CHECKER.IPTABLES[l3proto], {"-w","-t","raw","-L","-n"}, PROCESS_STD_NULL, PROCESS_STD_NULL)
	return p.pid and p.exit_code==0
end
local function ipt_supports_ct(l3proto)
	local script=[[
*raw
:test_ct - [0:0]
-A test_ct -j CT --notrack
COMMIT
]]
	local b = process_std_script(CHECKER.IPTABLES_RESTORE[l3proto], {"--noflush"}, script, PROCESS_STD_NULL, PROCESS_STD_NULL) == 0
	script=[[
*raw
:test_ct - [0:0]
-X test_ct
COMMIT
]]
	process_std_script(CHECKER.IPTABLES_RESTORE[l3proto], {"--noflush"}, script, PROCESS_STD_NULL, PROCESS_STD_NULL)
	return b
end

local function ipt_check_add(l3proto,arg,insert)
	local p
	local add = insert and "-I" or "-A"

	p = process_execute_wait(CHECKER.IPTABLES[l3proto], array_append("-C",arg), PROCESS_STD_NULL, PROCESS_STD_NULL)
	if p.pid and p.exit_code~=0 then
		p = process_execute_wait(CHECKER.IPTABLES[l3proto], array_append(add,arg))
		return p.pid and p.exit_code==0
	end
	return false
end
local function ipt_del(l3proto,arg)
	local p = process_execute_wait(CHECKER.IPTABLES[l3proto], array_append("-D",arg), PROCESS_STD_NULL, PROCESS_STD_NULL)
	return p.pid and p.exit_code==0
end
local function ipt_scheme(l3proto, l4proto, port, ips)
	local pid = getpid()
	local icmp_filter
	if tostring(l3proto)=="6" then
		icmp_filter="-p icmpv6 -m icmp6 --icmpv6-type"
	else
		icmp_filter="-p icmp -m icmp --icmp-type"
	end
	local iplist = table.concat(ips,',')

	local input1=string.format([[
*filter
:luacheck_input_accept_%u - [0:0]
:luacheck_input_%u - [0:0]
-F luacheck_input_accept_%u
]],
pid,
pid,
pid)
	local input2=""
	if l4proto=="tcp" then
		input2=string.format([[
-A luacheck_input_accept_%u -p tcp ! --syn -j ACCEPT
]],
pid)
	end
	local input3=string.format([[
-A luacheck_input_accept_%u -m conntrack --ctstate INVALID -j ACCEPT
-F luacheck_input_%u
-A luacheck_input_%u %s time-exceeded -m connmark --mark 0x%08X/0x%08X -j DROP
-A luacheck_input_%u -m connmark --mark 0x%08X/0x%08X -j ACCEPT
-A luacheck_input_%u ! -p %s -j RETURN
-A luacheck_input_%u -p %s ! --sport %s -j RETURN
-A luacheck_input_%u -s %s -j luacheck_input_accept_%u
COMMIT
]],
pid,
pid,
pid,icmp_filter,CHECKER.DESYNC_MARK,CHECKER.DESYNC_MARK,
pid,CHECKER.DESYNC_MARK,CHECKER.DESYNC_MARK,
pid,l4proto,
pid,l4proto,port,
pid,iplist,pid)

	local mangle=string.format([[
*mangle
:luacheck_input_%u - [0:0]
:luacheck_queue_%u - [0:0]
:luacheck_output_%u - [0:0]
-F luacheck_queue_%u
-A luacheck_queue_%u -j CONNMARK --or-mark 0x%08X
-A luacheck_queue_%u -j NFQUEUE --queue-num %u
-F luacheck_output_%u
-A luacheck_output_%u -m mark --mark 0x%08X/0x%08X -j RETURN
-A luacheck_output_%u ! -p %s -j RETURN
-A luacheck_output_%u -p %s ! --dport %u -j RETURN
-A luacheck_output_%u -d %s -j luacheck_queue_%u
-F luacheck_input_%u
-A luacheck_input_%u ! -p %s -j RETURN
-A luacheck_input_%u -p %s ! --sport %u -j RETURN
-A luacheck_input_%u -s %s -j luacheck_queue_%u
COMMIT
]],
pid,
pid,
pid,
pid,
pid,CHECKER.DESYNC_MARK,
pid,CHECKER.QNUM,
pid,
pid,CHECKER.DESYNC_MARK,CHECKER.DESYNC_MARK,
pid,l4proto,
pid,l4proto,port,
pid,iplist,pid,
pid,
pid,l4proto,
pid,l4proto,port,
pid,iplist,pid)

	local raw=""
	if CHECKER.IPTABLES_CT[l3proto] then
		local frag_filter = l3proto==6 and string.format("-p %s -m frag",l4proto) or "-f"

		raw=string.format([[
*raw
:luacheck_output_%u - [0:0]
-F luacheck_output_%u
-A luacheck_output_%u %s -j CT --notrack
-A luacheck_output_%u -m mark --mark 0x%08X/0x%08X -j CT --notrack
COMMIT
]],
pid,
pid,
pid,frag_filter,
pid,CHECKER.DESYNC_MARK,CHECKER.DESYNC_MARK)
	end

	local script = table.concat({input1,input2,input3,mangle,raw})
	if process_std_script(CHECKER.IPTABLES_RESTORE[l3proto], {"--noflush"}, script)~=0 then
		return false
	end

	return	ipt_check_add(l3proto,{"INPUT","-j","luacheck_input_"..pid}, true) and
		ipt_check_add(l3proto,{"INPUT","-t","mangle","-j","luacheck_input_"..pid}, true) and
		ipt_check_add(l3proto,{"OUTPUT","-t","mangle","-j","luacheck_output_"..pid}, true) and
		(not CHECKER.IPTABLES_CT[l3proto] or ipt_check_add(l3proto,{"OUTPUT","-t","raw","-j","luacheck_output_"..pid}, true))
end
local function ipt_scheme_del_ipv(l3proto)
	local pid = getpid()

	ipt_del(l3proto,{"INPUT","-j","luacheck_input_"..pid})
	ipt_del(l3proto,{"INPUT","-t","mangle","-j","luacheck_input_"..pid})
	ipt_del(l3proto,{"OUTPUT","-t","mangle","-j","luacheck_output_"..pid})
	if CHECKER.IPTABLES_CT[l3proto] then
		ipt_del(l3proto,{"OUTPUT","-t","raw","-j","luacheck_output_"..pid})
	end

	local del1=string.format([[
*filter
:luacheck_input_accept_%u - [0:0]
:luacheck_input_%u - [0:0]
-X luacheck_input_accept_%u
-X luacheck_input_%u
COMMIT
*mangle
:luacheck_input_%u - [0:0]
:luacheck_queue_%u - [0:0]
:luacheck_output_%u - [0:0]
-X luacheck_input_%u
-X luacheck_queue_%u
-X luacheck_output_%u
COMMIT
]],
pid,pid,pid,pid,pid,pid,pid,pid,pid,pid)

	local del2=""
	if CHECKER.IPTABLES_CT[l3proto] then
		del2=string.format([[
*raw
:luacheck_output_%u - [0:0]
-X luacheck_output_%u
COMMIT
]],
pid,pid)
	end

	local script = table.concat({del1,del2})
	if process_std_script(CHECKER.IPTABLES_RESTORE[l3proto], {"--noflush"}, script)~=0 then
		return false
	end
	return true
end
local function ipt_scheme_del()
	local b4 = ipt_scheme_del_ipv(4)
	local b6 = ipt_scheme_del_ipv(6)
	return b4 and b6
end


local function ipfw_scheme_del()
	process_execute_wait("ipfw",{"-qf","delete",CHECKER.IPFW_RULE_NUM})
end
local function ipfw_scheme(l3proto, l4proto, port, ips)
	local p, iplist

	ipfw_scheme_del()

	if ips then
		iplist = table.concat(ips,',')
	else
		iplist = "any"
	end
	p = process_execute_wait("ipfw",{"-qf","add",CHECKER.IPFW_RULE_NUM,"divert",CHECKER.IPFW_DIVERT_PORT,l4proto,"from","me","to",iplist,port,"ipversion",l3proto,"out","not","diverted"})
	if not p.pid then goto err end
	if l4proto=="tcp" then
		p = process_execute_wait("ipfw",{"-qf","add",CHECKER.IPFW_RULE_NUM,"divert",CHECKER.IPFW_DIVERT_PORT,l4proto,"from",iplist,port,"to","me","tcpflags","syn,ack","ipversion",l3proto,"in","not","diverted"})
		if not p.pid then goto err end
	end

	do return true end
::err::
	ipfw_scheme_del()
	return false
end

-- construct kernel mode ip filter for windivert
local function winws_ip_filter(l3proto, ips)
	if ips then
		local filter={}
		local v = l3proto=="6" and "v6" or ""
		for i,ip in ipairs(ips) do
			if #filter>0 then
				table.insert(filter, "or")
			end
			table.insert(filter, string.format("ip%s.DstAddr==%s or ip%s.SrcAddr==%s",v,ip,v,ip))
		end
		return table.concat(filter,' ')
	end
end
-- prepare firewall redirection
local function pktws_prepare(l3proto, l4proto, port, ips)
	if CHECKER.SIMULATE then return true end
	if UNAME=="CYGWIN" then
		WIN_L3PROTO = l3proto
		WIN_L4PROTO = l4proto
		WIN_PORT = port
		WIN_IP_FILTER = ips and {"--wf-raw-filter="..winws_ip_filter(l3proto,ips)} or {}
	elseif UNAME=="Linux" then
		return (CHECKER.FWTYPE=="iptables" and ipt_scheme or nft_scheme)(l3proto, l4proto, port, ips)
	elseif UNAME=="FreeBSD" then
		return ipfw_scheme(l3proto, l4proto, port, ips)
	else
		error(CHECKER.ANSI.RED.."unsupported os"..CHECKER.ANSI.RESET)
	end
	return true
end
-- clear firewall redirection
local function pktws_unprepare()
	if UNAME=="Linux" then
		return (CHECKER.FWTYPE=="iptables" and ipt_scheme_del or nft_scheme_del)()
	elseif UNAME=="FreeBSD" then
		return ipfw_scheme_del()
	end
end


local function curl_test_print_result(res)
	if not res then
		print(CHECKER.ANSI.RED.."ERROR"..CHECKER.ANSI.RESET)
	elseif res.errcode then
		print(CHECKER.ANSI.RED.."ERROR"..CHECKER.ANSI.RESET.." : "..res.errcode.." : "..res.errmsg)
	else
		if res.available then
			print(CHECKER.ANSI.GREEN.."!!!!! AVAILABLE !!!!!"..CHECKER.ANSI.RESET..(res.stderr~="" and ("\n"..res.stderr) or ""))
		elseif res.dpi_redirect then
			print("UNAVAILABLE : suspicious redirection "..res.http_code.." to : "..res.redirect_location)
		else
			print("UNAVAILABLE : "..(res.stderr or ("curl code "..res.curl_code)))
		end
	end
end

function curl_target_banner(target)
	local banner = table.concat({"curl_test","ipv"..target.l3proto,target.l4proto,target.url}," ")
	if target.curl_opt and #target.curl_opt>0 then
		banner=banner.." ("..table.concat(target.curl_opt," ")..")"
	end
	return banner
end
function strategy_banner(strategy)
	if not strategy or #strategy==0 then
		return "without bypass"
	end
	local d
	for i,arg in ipairs(strategy) do
		-- need to escape in shell ?
		if arg:find("[%s%c\"'`\\$&|;<>()%[%]{}*?~#]") then
			if not d then
				-- copy only if need to modify
				d=deepcopy(strategy)
			end
			d[i]='"'..arg..'"'
		end
	end
	return table.concat(d or strategy,' ')
end
-- single strategy test
-- strategy is the array of pktws non-system argument arrays (only actions: no --qnum, --uid, --wf-tcp-out, ...)
-- working is the array for strategies that worked. can be nil if not needed
-- returns bool : true = working, false = not working
function strategy_curl_single_tester(target, working, strategy)
	print("- "..curl_target_banner(target).." : "..strategy_banner(strategy))

	local available,res,pktws

	if CHECKER.SIMULATE then
		available = math.random(0,99)<CHECKER.SIM_SUCCESS_RATE
		print(available and CHECKER.ANSI.GREEN.."SIM SUCCESS"..CHECKER.ANSI.RESET or CHECKER.ANSI.RED.."SIM FAILED"..CHECKER.ANSI.RESET)
		goto ret
	end

	available=true

	-- do not run pktws for empty stratos
	if strategy and #strategy>0 then
		pktws = pktws_up(strategy)
		if not pktws.pid then
			print(CHECKER.ANSI.RED.."pktws error"..CHECKER.ANSI.RESET.." : "..pktws.errcode.." : "..pktws.errmsg)
			return false
		end
	end
	if target.parallel and target.repeats>1 then
		local p={}
		-- launch all curl instances without wait
		for n=1,target.repeats do
			p[n]=curl_test_start(target)
		end
		-- process results
		for n=1,target.repeats do
			io.stdout:write("[attempt ",n,"] ")
			if p[n].pid then
				res = curl_test_wait(p[n])
				curl_test_print_result(res)
				available = available and res and res.available
			else
				curl_test_print_result(p[n])
				available = false
			end
		end
	else
		for n=1,target.repeats do
			if target.repeats>1 then
				io.stdout:write("[attempt ",n,"] ")
			end
			res = curl_test(target)
			curl_test_print_result(res)
			available = available and res and res.available
			if not available and (target.scanlevel=="quick" or target.scanlevel=="veryquick") then
				break
			end
		end
	end
	pktws_down(pktws)
	if target.repeats>1 then
		print(available and CHECKER.ANSI.GREEN.."!!!!! AVAILABLE !!!!!"..CHECKER.ANSI.RESET or "UNAVAILABLE")
	end

::ret::
	if available and working then
		table.insert(working, strategy or {})
	end
	return available
end

-- tester - strategy test function. see strategy_curl_list_tester for example
-- returns working strategy table
local function strategy_curl_tester_unprotected(target, tester)
	local function copy_per_test_settings(to,from)
		-- copy per-test settings
		to.repeats = from.repeats or 1
		to.parallel = from.parallel
		to.scanlevel = from.scanlevel or "standard"
	end
	local curl_target, errcode, errmsg
	local all_working={}
	for i,url in ipairs(target.urls) do
		for j,l3proto in ipairs(target.l3proto) do
			curl_target,errcode,errmsg = curl_prepare_target(l3proto,target.l4proto,url,target.curl_opt,target.doh)
			if curl_target then
				table.insert(all_working,{url=url, domain=curl_target.domain, curl_opt=target.curl_opt, l3proto=l3proto, l4proto=target.l4proto, working={}})
				local working = all_working[#all_working].working

				copy_per_test_settings(curl_target, target)

				-- test without strategy
				if strategy_curl_single_tester(curl_target,working) and target.scanlevel~="force" then
					goto next_url
				end

				if not pktws_prepare(l3proto,target.l4proto,curl_target.port,curl_target.ips) then
					print(CHECKER.ANSI.RED.."could not prepare firewall redirection"..CHECKER.ANSI.RESET.." for ipv"..l3proto.." "..target.l4proto.." "..url)
					goto next_url
				end

				-- tester can implement any check logic
				if tester then
					tester(curl_target,working,target.param)
				end

				pktws_unprepare()
			else
				print(string.format("%scould not prepare test%s for ipv%u %s %s : %s : %s",
					CHECKER.ANSI.RED,CHECKER.ANSI.RESET,l3proto,target.l4proto,url,errcode,errmsg))
			end
::next_url::
			print()
		end
	end
	return all_working
end

local function cleanup_temp_files()
	local files = posix_glob.glob(CURL_HDR_FILE.."-*", 0)
	if files then
		for i,f in ipairs(files) do
			posix_unistd.unlink(f)
		end
	end
end
-- delete firewall rules, temp files and kill child processes
local function cleanup()
	kill_all_children(posix_signal.SIGKILL)
	posix_unistd.unlink(CURL_HDR_FILE)
	pktws_unprepare()
	wait_all_children()
	cleanup_temp_files()
end
-- MUST RUN ANY CHECK FUNCTION THROUGH THIS OR WILL HAVE UNDELETED FW RULES AND TEMP FILES !
-- signal handlers in C code raise lua error. this function catch them and do cleanup
local function luacheck_pcall(func,...)
	local function handle_result(bres, ...)
		if not bres then
			local errmsg = ...
			cleanup()
			error(CHECKER.ANSI.RED..errmsg..CHECKER.ANSI.RESET) -- throw error again and invoke pktws standard lua error kill
		end
		return ...
	end
	return handle_result(pcall(func,...))
end

-- this ensures nothing is left uncleared if something goes wrong
function strategy_curl_tester(...)
	return luacheck_pcall(strategy_curl_tester_unprotected,...)
end


-- sort and print curl test results
function strategy_curl_report_result(working)
	if not working then return end


	-- sort by domain, url, ip version, l4 protocol
	table.sort(working,
		function(a,b)
			return a.domain<b.domain or a.domain==b.domain and
			 (a.url<b.url or a.url==b.url and
			  (a.l3proto<b.l3proto or a.l3proto==b.l3proto and a.l4proto<b.l4proto))
		end
	)
	for i,target in ipairs(working) do
		print("- "..curl_target_banner(target))
		if #target.working==0 then
			print(" nothing worked")
		else
			for j,strategy in ipairs(target.working) do
				print(" "..strategy_banner(strategy))
			end
		end
		print()
	end
end

-- BLOCKCHECK COMMON

local SCANLEVELS={"veryquick","quick","standard","force"}

local function ipvs_tokenize(s)
	local IPVS = s or "46"
	local ipvs={}
	if IPVS:find("4", 1, true) then table.insert(ipvs,4) end
	if IPVS:find("6", 1, true) then table.insert(ipvs,6) end
	return ipvs
end

-- blockcheck-compatible per-test var constructor
-- which domains and protocols to test
function blockcheck_vars()
	local v={}
	local DOMAINS_S = os.getenv("DOMAINS")
	v.DOMAINS = DOMAINS_S and tokenize(DOMAINS_S) or {"rutracker.org"}
	v.ENABLE_HTTP = os.getenv("ENABLE_HTTP")~="0"
	v.ENABLE_HTTPS_TLS12 = os.getenv("ENABLE_HTTPS_TLS12")~="0"
	v.ENABLE_HTTPS_TLS13 = os.getenv("ENABLE_HTTPS_TLS13")=="1"
	v.ENABLE_HTTP3 = os.getenv("ENABLE_HTTP3")~="0"
	v.CURL_HTTPS_GET = os.getenv("CURL_HTTPS_GET")=="1"
	v.ipvs = ipvs_tokenize(os.getenv("IPVS"))
	v.REPEATS=tonumber(os.getenv("REPEATS")) or 1
	v.PARALLEL=os.getenv("PARALLEL")=="1"
	v.SCANLEVEL=os.getenv("SCANLEVEL") or "standard"
	if not array_search(SCANLEVELS,v.SCANLEVEL) then v.SCANLEVEL="standard" end
	v.DOH=os.getenv("DOH") or "x" -- contains DoH URL. "x" means disable
	return v
end

function test_curl_targets(targets, tester)
	local all_working={}
	for i,target in ipairs(targets) do
		-- call strategy_curl_tester for all targets. it prepares curl_target for every url and calls tester function "strategy_curl_list_tester"
		-- target.stratos is specific parameter for strategy_curl_list_tester
		-- collect and combine working stratos from all targets
		all_working = array_append(all_working, strategy_curl_tester(target, tester))
	end
	return all_working
end

function test_and_report_curl_targets(...)
	print()
	local working = test_curl_targets(...)
	-- now report what worked. output is sorted by domain,url,l3proto,p4proto
	print("\n* "..CHECKER.ANSI.BOLD.."SUMMARY"..CHECKER.ANSI.RESET.."\n")
	strategy_curl_report_result(working)
end

function domains_to_url(domains, scheme)
	local urls={}
	for i,dom in ipairs(domains) do
		table.insert(urls,table.concat({scheme,"://",dom}))
	end
	return urls
end
function blockcheck_urls(domains)
	return domains_to_url(domains,"http"), domains_to_url(domains,"https")
end

function make_blockcheck_target(blockcheck_vars, urls, l4proto, curl_opt, param)
	return
	 {l3proto=blockcheck_vars.ipvs,
	  l4proto=l4proto,
	  urls=urls,
	  curl_opt=curl_opt,
	  doh=blockcheck_vars.DOH,
	  repeats=blockcheck_vars.REPEATS,
	  parallel=blockcheck_vars.PARALLEL,
	  scanlevel=blockcheck_vars.SCANLEVEL,
	  param=param}
end
function https_get_mod(blockcheck_vars)
	return blockcheck_vars.CURL_HTTPS_GET and {} or {"-I"}
end

-- print caller's name
function print_script_name(level)
	local s = name or debug.getinfo(level or 2, "n").name
	if s then
		print (CHECKER.ANSI.YELLOW.."* script"..CHECKER.ANSI.RESET.." : "..s)
	end
end

-- run specified test from specified module
function luacheck(module_file_name, test_name, param)
	local mod = require_lua_file(module_file_name)
	if type(mod)=="table" then
		if not mod[test_name] then
			error(string.format("test '%s' is absent in '%s'",test_name,module_file_name))
		end
		return mod[test_name](param)
	else
		error("luacheck module should return table")
	end
end

-- BLOCKCHECK CUSTOM

-- simple linear strategy list tester (same as custom in blockcheck2)
-- takes strategy array
function strategy_curl_list_tester(target, working, strategies)
	for i,strategy in ipairs(strategies) do
		strategy_curl_single_tester(target, working, strategy)
	end
end

-- check linear strategy list produced by stratos_list_factory
-- stratos = strategy list , vars = blockcheck compatible options
function luacheck_blockcheck_list(stratos, vars)
	-- check engine requires full URLs, not blockcheck-compatible domain or domain/uri
	local target_http_urls, target_https_urls = blockcheck_urls(vars.DOMAINS)

	-- stratos are not strategy_curl_tester target's part. they are strategy_curl_list specific parameter.
	-- strategy_curl_tester know nothing about stratos and do not use. it's opaque tester's parameter.
	local targets = {}
	if vars.ENABLE_HTTP then
		table.insert(targets, make_blockcheck_target(
		  vars, target_http_urls, "tcp", nil, stratos.http))
	end
	if vars.ENABLE_HTTPS_TLS12 then
		table.insert(targets, make_blockcheck_target(
		  vars, target_https_urls, "tcp", array_append(CHECKER.TLS12_MOD, https_get_mod(vars)), stratos.https_12))
	end
	if vars.ENABLE_HTTPS_TLS13 then
		table.insert(targets, make_blockcheck_target(
		  vars, target_https_urls, "tcp", array_append(CHECKER.TLS13_MOD, https_get_mod(vars)), stratos.https_13))
	end
	if vars.ENABLE_HTTP3 then
		table.insert(targets, make_blockcheck_target(
		  vars, target_https_urls, "udp", array_append(CHECKER.HTTP3_MOD, https_get_mod(vars)), stratos.http3))
	end

	test_and_report_curl_targets(targets, strategy_curl_list_tester)
end



-- INTERACTIVE PART

local noise = require "linenoise"

function checker_final_pause()
	print("press enter to continue")
	io.flush()
	posix_termio.tcflush(posix_unistd.STDIN_FILENO, posix_termio.TCIFLUSH)
	io.read()
end

-- ask something from terminal and throw error if they ctrl+C
function linenoise(prompt)
	local s
	if posix_unistd.isatty(posix_unistd.STDOUT_FILENO) then
		s = noise.linenoise(prompt)
	else
		-- stdout redirected. linenoise hangs. use simple input without arrows, page up/down, etc
		io.write(prompt)
		io.flush()
		s = io.read()
	end
	if not s then
		error(CHECKER.ANSI.RED.."CANCELLED"..CHECKER.ANSI.RESET)
	end
	return s
end
-- def and return are bools
function ask_yes_no(prompt, def)
	local input

	repeat
		input = linenoise(string.format("%s (default : %s) (Y/N) ? ", prompt, def and 'Y' or 'N')):lower()
	until input=="" or input=="y" or input=='n'

	if input=="" then return def
	elseif input=='y' then return true
	else return false
	end
end
-- user can input option number (1..#list) or in-list value or default value
function ask_list(list, def)
	local input,idx

	for i,v in ipairs(list) do
		print(i.." : "..v)
	end
	repeat
		input = linenoise("your choice (default : "..(def or "")..") : ")
		if input~="" then
			idx = tonumber(input)
			if not idx or idx<1 or idx>#list or idx~=math.floor(idx) then
				idx = array_search(list,input)
			end
		end
	until input=="" or input==def or idx

	local choice = idx and list[idx] or def
	if choice then
		print("selected : "..choice)
	end

	return choice
end
-- user can input multiple space separated values or indexes
function ask_list_multi(list, def)
	local input,idx,choices

	for i,v in ipairs(list) do
		print(i.." : "..v)
	end
	repeat
::again::
		choices={}
		input = linenoise("your choice (multiple choices space separated, default : "..(def or "")..") : ")
		local inputs = tokenize(input)
		for i,v in ipairs(inputs) do
			idx = tonumber(v)
			if not idx or idx<1 or idx>#list or idx~=math.floor(idx) then
				idx = array_search(list,v)
			end
			if not idx then goto again end
			table.insert(choices,list[idx])
		end
		if #choices==0 then
			table.insert(choices,def)
		end
	until #choices>0

	print("selected : "..table.concat(choices," "))
	return choices
end
-- ask basic blockcheck vars
function blockcheck_vars_interactive()
	local bvars = blockcheck_vars()

	local input

	print("specify domain(s) to test. multiple domains are space separated. URIs are supported (rutracker.org/forum/index.php)")
	input = linenoise(string.format("domain(s) (default: %s) : ",table.concat(bvars.DOMAINS,' ')))
	if input~="" then bvars.DOMAINS = tokenize(input) end

	print()
	local secure_dns = ask_yes_no("use secure DNS server", bvars.DOH~=nil and bvars.DOH~="x")
	if secure_dns then
		local dohs = CHECKER.DOH_SERVERS
		local doh = bvars.DOH or "x"
		if dohs then
			if doh~="x" and not array_search(dohs, doh) then
				dohs = deepcopy(dohs)
				table.insert(dohs,doh)
			end
		else
			dohs = {doh~="x" and doh or nil}
		end
		if #dohs==0 then
			print(CHECKER.ANSI.RED.."no secure DNS servers configured. DoH disabled"..CHECKER.ANSI.RESET)
			bvars.DOH = "x"
		else
			bvars.DOH = ask_list(dohs, doh=="x" and dohs[1] or doh)
		end
	else
		bvars.DOH = "x"
	end

	print()
	repeat
		input = linenoise("ip protocol version(s) - 4, 6 or 46 for both (default: "..table.concat(bvars.ipvs)..") : ")
	until input=="" or input=='4' or input=='6' or input=='46'
	if input~="" then bvars.ipvs = ipvs_tokenize(input) end

	print()
	bvars.ENABLE_HTTP = ask_yes_no("check http",bvars.ENABLE_HTTP)
	bvars.ENABLE_HTTPS_TLS12 = ask_yes_no("check https tls 1.2",bvars.ENABLE_HTTPS_TLS12)
	bvars.ENABLE_HTTPS_TLS13 = ask_yes_no("check https tls 1.3",bvars.ENABLE_HTTPS_TLS13)
	bvars.ENABLE_HTTP3 = ask_yes_no("check http3 QUIC",bvars.ENABLE_HTTP3)

	print()
	print("sometimes ISPs use multiple DPIs or load balancing. bypass strategies may work unstable.")
	repeat
		input = linenoise("how many times to repeat each test (default: "..bvars.REPEATS..") : ")
	until input=="" or tonumber(input)
	if input~="" then bvars.REPEATS=tonumber(input) end

	if bvars.REPEATS>1 then
		bvars.PARALLEL = ask_yes_no("parallel attempts", bvars.PARALLEL)
	end

	print()
	print("veryquick - same as quick, and also stop testing more variations of a strategy family once one already succeeds")
	print("quick     - in multi-attempt mode skip further attempts after first failure. skip some test blocks.")
	print("standard  - do investigation what works on your DPI")
	print("force     - scan maximum despite of result")
	bvars.SCANLEVEL = ask_list(SCANLEVELS,bvars.SCANLEVEL)

	return bvars
end


-- SYSINFO

local function print_sysinfo()
	-- global once
	if LUA_CHECKER_SYSINFO_PRINTED or os.getenv("NO_SYSINFO") then
		return
	end

	print()
	print("luacheck")
	print("uname: "..UNAME_ALL.sysname)
	print("release: "..UNAME_ALL.release)
	print("ver: "..UNAME_ALL.version)
	print("arch: "..UNAME_ALL.machine)
	io.flush()
	if posix_sys_stat.stat("/etc/os-release") then
		process_execute_wait("grep",{"-e","^NAME=","-e","^VERSION=","/etc/os-release"},nil,PROCESS_STD_NULL)
	end
	print("firewall: "..CHECKER.FWTYPE)
	if CHECKER.FWTYPE=="iptables" then
		print("iptables raw  : "..tostring(CHECKER.IPTABLES_RAW[4]))
		print("ip6tables raw : "..tostring(CHECKER.IPTABLES_RAW[6]))
		print("iptables ct   : "..tostring(CHECKER.IPTABLES_CT[4]))
		print("ip6tables ct  : "..tostring(CHECKER.IPTABLES_CT[6]))
	end
	process_execute_wait(CHECKER.CURL,{"--version"})
	if UNAME=="CYGWIN" then
		process_execute_wait("cmd",{"/c","ver"})
	end

	LUA_CHECKER_SYSINFO_PRINTED=true
end


-- INIT

local function prepare_fwtype()
	if UNAME=="Linux" then
		CHECKER.IPTABLES = { [4] = os.getenv("IPTABLES") or "iptables", [6] = os.getenv("IP6TABLES") or "ip6tables" }
		CHECKER.IPTABLES_RESTORE = { [4] = CHECKER.IPTABLES[4].."-restore", [6] = CHECKER.IPTABLES[6].."-restore" }

		CHECKER.FWTYPE = os.getenv("FWTYPE")
		if CHECKER.FWTYPE then
			if CHECKER.FWTYPE=="nftables" then
				if not nft_present() then
					error("nftables unavailable")
				end
			elseif CHECKER.FWTYPE=="iptables" then
				if not ipt_present(4) then
					error("iptables unavailable")
				end
				if not ipt_present(6) then
					error("ip6tables unavailable")
				end
			else
				error("invalid fwtype : "..CHECKER.FWTYPE)
			end
		else
			if nft_present() then
				CHECKER.FWTYPE="nftables"
			elseif ipt_present(4) and ipt_present(6) then
				CHECKER.FWTYPE="iptables"
			else
				error("both iptables and nftables unavailable")
			end
		end
		if CHECKER.FWTYPE=="iptables" then
			CHECKER.IPTABLES_RAW = {[4] = ipt_supports_raw(4), [6] = ipt_supports_raw(6)}
			CHECKER.IPTABLES_CT = {
				[4] = CHECKER.IPTABLES_RAW[4] and ipt_supports_ct(4),
				[6] = CHECKER.IPTABLES_RAW[6] and ipt_supports_ct(6)}
		end
	elseif UNAME=="FreeBSD" then
		CHECKER.FWTYPE="ipfw"
	elseif UNAME=="CYGWIN" then
		CHECKER.FWTYPE="windivert"
	else
		error("unsupported os")
	end
end

-- fill constants once
local function prepare()
	UNAME=sysname()
	UNAME_ALL=uname()

	-- in Windows /tmp will not work for native processes
	-- windows curl accepts paths with straight slash
	local tmp = os.getenv("TEMP") or os.getenv("TMP") or "/tmp"
	if UNAME=="CYGWIN" then
		tmp = tmp:gsub("^/cygdrive/(%a)/", "%1:/")
		tmp = tmp:gsub("[/\\]+$", "")
	end
	if UNAME=="Linux" and not posix_sys_stat.stat(tmp) and posix_sys_stat.stat("/data/local/tmp") then
		-- android
		tmp="/data/local/tmp"
	end
	TMPDIR=tmp

	CURL_HDR_FILE=TMPDIR.."/luacheck-hdr-"..getpid()

	local zapret_base = os.getenv("ZAPRET_BASE")
	if zapret_base then
		zapret_base=posix_stdlib.realpath(zapret_base)
		if not zapret_base then
			error(CHECKER.ANSI.RED.."ZAPRET_BASE not found"..CHECKER.ANSI.RESET)
		end
		LUADIR=posix_stdlib.realpath(LUADIR or (zapret_base.."/lua"))
		MDIG=posix_stdlib.realpath(MDIG or (zapret_base.."/mdig/mdig"))
	else
		-- guess where MDIG and LUADIR are
		-- EXE and EXEDIR point to the real binary path, not to the link it was launched from
		-- EXEDIR it can be /opt/zapret2/binaries/arch (if linked from /opt/zapret2/nfq2) or /opt/zapret2/nfq2 (if not linked)
		local exedir = os.getenv('EXEDIR')
		local mdig=posix_stdlib.realpath(exedir.."/mdig")
		if mdig then
			-- mdig in the same directory as we are
			zapret_base=posix_stdlib.realpath(exedir.."/../..")
		else
			mdig=posix_stdlib.realpath(exedir.."/../mdig/mdig")
			if mdig then
				zapret_base=posix_stdlib.realpath(exedir.."/..")
			end
		end
		if zapret_base=='/' then zapret_base=nil end -- something wrong, detection failed
		if not MDIG then MDIG=mdig end
		if MDIG then MDIG=posix_stdlib.realpath(MDIG) end
		if LUADIR then
			LUADIR=posix_stdlib.realpath(LUADIR)
		else
			LUADIR=posix_stdlib.realpath(exedir.."/lua")
			if not LUADIR and zapret_base then
				LUADIR=posix_stdlib.realpath(zapret_base.."/lua")
			end
		end
	end
	if not MDIG then
		error(CHECKER.ANSI.RED.."mdig not found"..CHECKER.ANSI.RESET)
	end
	if not LUADIR then
		error(CHECKER.ANSI.RED.."LUADIR not found"..CHECKER.ANSI.RESET)
	end

	LUABASE={'--lua-init=@'..LUADIR..'/zapret-lib.lua', '--lua-init=@'..LUADIR..'/zapret-antidpi.lua'}

	prepare_fwtype()
end

prepare()
print_sysinfo()
