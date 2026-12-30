--[[

Lua based strategy tester. Replacement for blockcheck2.sh shell script.

It supports Linux (nftables only), FreeBSD and CYGWIN.
Uses --interpreter mode of pktws itself and does not require shell scripts.
Requires curl with --connect-to and --tls-max options support. Older mbedtls curl's do not support --tls-max.
OpenSSL and LibreSSL are OK.

Start exploring from the luacheck_example() and luacheck_example_interactive() functions.
To implement custom check logic write your own tester function. See strategy_curl_list_tester().

Example commands :

/opt/zapret2/nfq2/nfqws2 --interpreter --lua-init=@/opt/zapret2/lua/zapret-lib.lua --lua-init=@/opt/zapret2/lua/zapret-checker.lua --lua-init="luacheck_example()"
/opt/zapret2/nfq2/nfqws2 --interpreter --lua-init=@/opt/zapret2/lua/zapret-lib.lua --lua-init=@/opt/zapret2/lua/zapret-checker.lua --lua-init="luacheck_example_interactive()"
/opt/zapret2/nfq2/nfqws2 --interpreter --lua-init=@/opt/zapret2/lua/zapret-lib.lua --lua-init=@/opt/zapret2/lua/zapret-checker.lua --lua-init="luacheck_standard()"
/opt/zapret2/nfq2/nfqws2 --interpreter --lua-init=@/opt/zapret2/lua/zapret-lib.lua --lua-init=@/opt/zapret2/lua/zapret-checker.lua --lua-init="luacheck_standard_interactive()"

INTERPRETER MODE ONLY OR WILL NOT WORK  !

CYGWIN often fails to fork. partially fixed by retry. if not enough apply fix.
fix disables ASLR and decreases code security. good to unfix outside of luacheck.
fix: powershell "Set-ProcessMitigation -Name winws2.exe -Disable ForceRelocateImages, BottomUp"
unfix: reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\winws2.exe" /f

]]

if not CHECKER then -- once
	-- overridable config than remains unchanged during all tests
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
		SIM_SUCCESS_RATE=tonumber(os.getenv("SIM_SUCCESS_RATE")) or 10
	}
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

if not CHECKER_ANSI then
	-- global var
	CHECKER_ANSI = {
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
	}
	if os.getenv("NO_COLOR") then
		for k,v in pairs(ANSI) do
			ANSI[k]=""
		end
	end
end

-- lua exit guard timer. if something goes wrong it fill not let pktws run in the background indefinitely
local GUARDED="--lua-init=timer_set('exit_guard',function(name,data) io.stderr:write('exit_guard\\n'); os.exit(3000); end,20000,true)"
local MDIG = os.getenv("MDIG")
local LUADIR = os.getenv("LUADIR")
local UNAME, UNAME_ALL, LUABASE
local WIN_L3PROTO, WIN_L4PROTO, WIN_PORT, WIN_IP_FILTER
local MDIG_CACHE={}
local TMPDIR, CURL_HDR_FILE
local PROCESS_GROUP_ID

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
	TMPDIR=tmp
	CURL_HDR_FILE=TMPDIR.."/luacheck-hdr-"..getpid()

	local zapret_base = os.getenv("ZAPRET_BASE")
	if zapret_base then
		zapret_base=posix_stdlib.realpath(zapret_base)
		if not zapret_base then
			error(CHECKER_ANSI.RED.."ZAPRET_BASE not found"..CHECKER_ANSI.RESET)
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
		error(CHECKER_ANSI.RED.."mdig not found"..CHECKER_ANSI.RESET)
	end
	if not LUADIR then
		error(CHECKER_ANSI.RED.."LUADIR not found"..CHECKER_ANSI.RESET)
	end

	LUABASE={'--lua-init=@'..LUADIR..'/zapret-lib.lua', '--lua-init=@'..LUADIR..'/zapret-antidpi.lua'}
end

prepare()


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

PROCESS_STD_CLOSE=1
PROCESS_STD_REDIRECT=2
-- stdout, stderr, stdin take nil (inherit parent fd), PROCESS_STD_CLOSE, PROCESS_STD_REDIRECT or lua io.file handle
-- return {pid, stdout, stderr, stdin} if success. std* are io.file handles
-- stdout,stderr,stderr available only if mode = PROCESS_STD_REDIRECT
-- return {errcode, errmsg} if failed
-- special exit code 127 if exec failed. can read exec errmsg from stderr if redirected
local function process_execute_real(exe, arg, stdout, stderr, stdin)
	local argv, pid, errmsg, err, nothing
	local stdout_r, stdout_w, stdout_r, stdout_w, stdin_r, stdin_w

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
			errmsg = stdout_w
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

	argv = arg
	argv[0] = exe

	collectgarbage("collect") -- minimize process memory size (important in CYGWIN)
	pid, errmsg, err = posix_unistd.fork()
	if pid == nil then
		goto err
	elseif pid == 0 then
		if not PROCESS_GROUP_ID or not posix_unistd.setpid("p", 0, PROCESS_GROUP_ID) then
			-- group died. renew group id
			posix_unistd.setpid("p", 0, 0)
		end

		if io.type(stdout) == "file" then
			posix_unistd.dup2(posix_stdio.fileno(stdout), posix_unistd.STDOUT_FILENO)
			stdout:close()
		elseif stdout_r then
			posix_unistd.close(stdout_r)
			posix_unistd.dup2(stdout_w, posix_unistd.STDOUT_FILENO)
			posix_unistd.close(stdout_w)
		elseif stdout == PROCESS_STD_CLOSE then
			posix_unistd.close(posix_unistd.STDOUT_FILENO)

		end
		if io.type(stderr) == "file" then
			posix_unistd.dup2(posix_stdio.fileno(stderr), posix_unistd.STDERR_FILENO)
			stderr:close()
		elseif stderr_r then
			posix_unistd.close(stderr_r)
			posix_unistd.dup2(stderr_w, posix_unistd.STDERR_FILENO)
			posix_unistd.close(stderr_w)
		elseif stderr == PROCESS_STD_CLOSE then
			posix_unistd.close(posix_unistd.STDERR_FILENO)
		end
		if io.type(stdin) == "file" then
			posix_unistd.dup2(posix_stdio.fileno(stdin), posix_unistd.STDIN_FILENO)
			stdin:close()
		elseif stdin_w then
			posix_unistd.close(stdin_w)
			posix_unistd.dup2(stdin_r, posix_unistd.STDIN_FILENO)
			posix_unistd.close(stdin_r)
		elseif stdin == PROCESS_STD_CLOSE then
			posix_unistd.close(posix_unistd.STDIN_FILENO)
		end
		nothing, errmsg, err = posix_unistd.execp(exe, argv)
		posix_unistd.write(posix_unistd.STDERR_FILENO, errmsg.."\n")
		posix_unistd._exit(127)
	else
		if not PROCESS_GROUP_ID then PROCESS_GROUP_ID=pid end
		if not posix_unistd.setpid("p", pid, PROCESS_GROUP_ID) then
			-- group died. renew group id
			PROCESS_GROUP_ID=pid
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
		end
		if stdout_w then posix_unistd.close(stdout_w) end
		if stderr_w then posix_unistd.close(stderr_w) end
		if stdin_r then posix_unistd.close(stdin_r) end
		return { pid = pid, stdout = stdout_f, stderr = stderr_f, stdin = stdin_f }
	end

::err::
	for i,f in pairs({stdout_f, stderr_f, stdin_f}) do
		if io.type(f)=='file' then f:close() end
	end
	for i,fd in pairs({stdout_r,stdout_w,stderr_r,stderr_w,stdin_r,stdin_w}) do
		if fd then posix_unistd.close(fd) end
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

function process_execute_wait(exe, arg, stdout, stderr)
	local p = process_execute(exe, arg, stdout, stderr)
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

-- l3proto=4|6
-- return nil, errcode (number or string), errmsg  if failed
function mdig_resolve(l3proto, host)
	local p = process_execute(MDIG, {"--family="..l3proto}, PROCESS_STD_REDIRECT, nil, PROCESS_STD_REDIRECT)
	if not p.pid then return nil, p.errcode, p.errmsg end
	p.stdin:write(host,"\n")
	--p.stdin:flush()
	p.stdin:close()

	local out = p.stdout:read("*a")
	p.stdout:close()

	local ips = {}
	for line in out:gmatch("([^\r\n]*)\r?\n?") do
		if #line>0 then
			table.insert(ips, line)
		end
	end

	local pid,r2,r3 = posix_sys_wait.wait(p.pid)
	if not pid then
		return nil, r3, r2
	elseif r3==127 then
		return nil, "dig_failed", "mdig exec error"
	elseif r3~=0 then
		return nil, "dig_failed", "mdig returned error code : "..r3
	end

	if #ips==0 then
		return nil, "unresolvable", "no ipv"..l3proto.." address for "..host
	end

	return ips
end
-- cached version of mdig_resolve. resolve only once then remember
function mdig_resolve_cached(l3proto, host)
	if MDIG_CACHE[host] and MDIG_CACHE[host][l3proto] then
		return MDIG_CACHE[host][l3proto]
	end
	local ips,errcode,errmsg = mdig_resolve(l3proto, host)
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
function curl_prepare_target(l3proto, l4proto, url, curl_opt)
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
	target.ips,errcode,errmsg = mdig_resolve_cached(l3proto,dis.domain)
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
function parse_http_hdr(hdrfile, domain)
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
function parse_http_hdr(hdr, domain)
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
function parse_http_hdr_file(hdrfile, domain)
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
		"-SsA",CHECKER.USER_AGENT,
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
	local p = process_execute(CHECKER.CURL, opt, io.open("/dev/null","w") or PROCESS_STD_CLOSE, PROCESS_STD_REDIRECT)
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
	local p = process_execute(os.getenv('EXE'), array_append("--ready-fd="..ready_w,arg), PROCESS_STD_CLOSE)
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
		error(CHECKER_ANSI.RED.."unsupported os"..CHECKER_ANSI.RESET)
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
	process_execute_wait("nft",{"delete table",ipv,CHECKER.NFT_TABLE}, nil, PROCESS_STD_CLOSE) -- 2>/dev/null
	local cmd={
		{"create table",ipv,CHECKER.NFT_TABLE},
		{"add chain",ipv,CHECKER.NFT_TABLE,"postnat","{ type filter hook postrouting priority 102; }"},
		{"add rule",ipv,CHECKER.NFT_TABLE,"postnat",l4proto,"dport",port,"mark and",CHECKER.DESYNC_MARK,"== 0",ipf_d,"ct mark set ct mark or",CHECKER.DESYNC_MARK,"queue num",CHECKER.QNUM},
		{"add chain",ipv,CHECKER.NFT_TABLE,"prenat { type filter hook prerouting priority -102; }"},
		{"add chain",ipv,CHECKER.NFT_TABLE,"predefrag { type filter hook output priority -402; }"},
		{"add rule",ipv,CHECKER.NFT_TABLE,"predefrag mark and ",CHECKER.DESYNC_MARK,"!=0 notrack"},
		{"add rule",ipv,CHECKER.NFT_TABLE,"prenat",icmp,"type time-exceeded ct mark and",CHECKER.DESYNC_MARK,"!= 0 drop"},
		{"add rule",ipv,CHECKER.NFT_TABLE,"prenat",icmp,"type time-exceeded ct state invalid drop"}
	}
	if l4proto=="tcp" then
		-- needed by autottl
		table.insert(cmd,{"add rule",ipv,CHECKER.NFT_TABLE,"prenat tcp sport",port,"tcp flags & (syn | ack) == (syn | ack)",ipf_s,"queue num",CHECKER.QNUM})
	end

	for i,arg in ipairs(cmd) do
		p = process_execute_wait("nft",arg)
		if not p.pid then
			process_execute_wait("nft",{"delete table",ipv,CHECKER.NFT_TABLE}, nil, PROCESS_STD_CLOSE) -- 2>/dev/null
			return false
		end
	end
	-- process_execute_wait("nft",{"list table",ipv,CHECKER.NFT_TABLE})
	return true
end
local function nft_scheme_del()
	process_execute_wait("nft",{"delete table ip",CHECKER.NFT_TABLE}, nil, PROCESS_STD_CLOSE) -- 2>/dev/null
	process_execute_wait("nft",{"delete table ip6",CHECKER.NFT_TABLE}, nil, PROCESS_STD_CLOSE) -- 2>/dev/null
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
		return nft_scheme(l3proto, l4proto, port, ips)
	elseif UNAME=="FreeBSD" then
		return ipfw_scheme(l3proto, l4proto, port, ips)
	else
		error(CHECKER_ANSI.RED.."unsupported os"..CHECKER_ANSI.RESET)
	end
	return true
end
-- clear firewall redirection
local function pktws_unprepare()
	if UNAME=="Linux" then
		return nft_scheme_del()
	elseif UNAME=="FreeBSD" then
		return ipfw_scheme_del()
	end
end


local function curl_test_print_result(res)
	if not res then
		print(CHECKER_ANSI.RED.."ERROR"..CHECKER_ANSI.RESET)
	elseif res.errcode then
		print(CHECKER_ANSI.RED.."ERROR"..CHECKER_ANSI.RESET.." : "..res.errcode.." : "..res.errmsg)
	else
		if res.available then
			print(CHECKER_ANSI.GREEN.."!!!!! AVAILABLE !!!!!"..CHECKER_ANSI.RESET..(res.stderr~="" and ("\n"..res.stderr) or ""))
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
		print(available and CHECKER_ANSI.GREEN.."SIM SUCCESS"..CHECKER_ANSI.RESET or CHECKER_ANSI.RED.."SIM FAILED"..CHECKER_ANSI.RESET)
		goto ret
	end

	available=true

	-- do not run pktws for empty stratos
	if strategy and #strategy>0 then
		pktws = pktws_up(strategy)
		if not pktws.pid then
			print(CHECKER_ANSI.RED.."pktws error"..CHECKER_ANSI.RESET.." : "..pktws.errcode.." : "..pktws.errmsg)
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
		print(available and CHECKER_ANSI.GREEN.."!!!!! AVAILABLE !!!!!"..CHECKER_ANSI.RESET or "UNAVAILABLE")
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
			curl_target,errcode,errmsg = curl_prepare_target(l3proto,target.l4proto,url,target.curl_opt)
			if curl_target then
				table.insert(all_working,{url=url, domain=curl_target.domain, curl_opt=target.curl_opt, l3proto=l3proto, l4proto=target.l4proto, working={}})
				local working = all_working[#all_working].working

				copy_per_test_settings(curl_target, target)

				-- test without strategy
				if strategy_curl_single_tester(curl_target,working) and target.scanlevel~="force" then
					goto next_url
				end

				if not pktws_prepare(l3proto,target.l4proto,curl_target.port,curl_target.ips) then
					print(CHECKER_ANSI.RED.."could not prepare firewall redirection"..CHECKER_ANSI.RESET.." for ipv"..l3proto.." "..target.l4proto.." "..url)
					goto next_url
				end

				-- tester can implement any check logic
				if tester then
					tester(curl_target,working,target.param)
				end

				pktws_unprepare()
			else
				print(CHECKER_ANSI.RED.."could not prepare test"..CHECKER_ANSI.RESET.." for '"..url.."' : "..errcode.." : "..errmsg)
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
local function luacheck(func,...)
	local function handle_result(bres, ...)
		if not bres then
			local errmsg = ...
			cleanup()
			error(CHECKER_ANSI.RED..errmsg..CHECKER_ANSI.RESET) -- throw error again and invoke pktws standard lua error kill
		end
		return ...
	end
	return handle_result(pcall(func,...))
end

-- this ensures nothing is left uncleared if something goes wrong
function strategy_curl_tester(...)
	return luacheck(strategy_curl_tester_unprotected,...)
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
	print("\n* "..CHECKER_ANSI.BOLD.."SUMMARY"..CHECKER_ANSI.RESET.."\n")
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
		print (CHECKER_ANSI.YELLOW.."* script"..CHECKER_ANSI.RESET.." : "..s)
	end
end

-- tester knows nothing about TLS version. it's determined only by curl options.
-- options can depend on curl version. curl linked with old mbedTLS does not support --tls-max and will fail
local TLS12_MOD={"--tlsv1.2","--tls-max","1.2"}
local TLS13_MOD={"--tlsv1.3","--tls-max","1.3"}
local HTTP3_MOD={"--http3-only"}
local WSSIZE_MOD={"--lua-desync=wssize:wsize=1:scale=6"}
local TTL_MOD={[4]="ip_ttl=", [6]="ip6_ttl="}
local AUTOTTL_MOD={[4]="ip_autottl=", [6]="ip6_autottl="}
local HOSTFAKE_MOD={
	"",
	":disorder_after",
	":midhost=midsld",
	":midhost=midsld:disorder_after",
	":nofake1",
	":nofake1:disorder_after",
	":nofake2",
	":nofake2:disorder_after",
	":nofake2:midhost=midsld",
	":nofake2:midhost=midsld:disorder_after"
}
local PAYLOAD_FILTER={
	http="--payload=http_req",
	https_12="--payload=tls_client_hello",
	https_13="--payload=tls_client_hello",
	http3="--payload=quic_initial"
}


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
		  vars, target_https_urls, "tcp", array_append(TLS12_MOD, https_get_mod(vars)), stratos.https_12))
	end
	if vars.ENABLE_HTTPS_TLS13 then
		table.insert(targets, make_blockcheck_target(
		  vars, target_https_urls, "tcp", array_append(TLS13_MOD, https_get_mod(vars)), stratos.https_13))
	end
	if vars.ENABLE_HTTP3 then
		table.insert(targets, make_blockcheck_target(
		  vars, target_https_urls, "udp", array_append(HTTP3_MOD, https_get_mod(vars)), stratos.http3))
	end

	test_and_report_curl_targets(targets, strategy_curl_list_tester)
end

-- strategy definition can be in separate lua file (like config)
-- each strategy element is pktws non-system arg (only actions: no --qnum, --uid, --wf-tcp-out, ...)
-- space separation will not work : {"--payload=http_req --lua-desync=http_hostcase"} IS WRONG !
function stratos_example()
	return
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
end

function luacheck_example()
	luacheck_blockcheck_list(stratos_example(), blockcheck_vars())
end



-- BLOCKCHECK STANDARD

local STD_ALL_TESTS={
	"basic_http",
	"misc_http", "misc_https",
	"oob_http", "oob_https",
	"multi_http", "multi_https",
	"seqovl_http", "seqovl_https",
	"syndata_http", "syndata_https",
	"fake_http", "fake_https",
	"faked_http", "faked_https",
	"hostfake_http", "hostfake_https",
	"fake_multi_http", "fake_multi_https",
	"fake_faked_http", "fake_faked_https",
	"fake_hostfake_http", "fake_hostfake_https",
	"quic",
	"wssize"
}

local function curl_standard_rt_init(param)
	if not param.skip then param.skip={} end
end
-- use this when it's simplier to implement separate http and https testers
local function curl_standard_proto_fork(target, working, param, notest_http, notest_https, testf_http, testf_https)
	local testf
	if param.proto=="http" and not notest_http then
		testf=testf_http
	elseif (param.proto=="https_12" or param.proto=="https_13") and not notest_https then
		testf=testf_https
	else
		return
	end
	print_script_name(3)

	curl_standard_rt_init(param)
	testf(target, working, param)
end
local function curl_standard_splits(target, param)
	if param.proto=="http" then
		return {'method+2','midsld','method+2,midsld'}
	elseif param.proto=="https_12" or param.proto=="https_13" then
		return (target.scanlevel=="quick" or target.scanlevel=="veryquick")
		 and {"1","midsld","1,midsld","host+1,midsld-2,midsld,midsld+2,endhost-1"}
		 or {"2","1","sniext+1","sniext+4","host+1","midsld","1,midsld","1,midsld,1220","1,sniext+1","host+1,midsld-2,midsld,midsld+2,endhost-1"}
	else
		return {}
	end
end
local function curl_standard_ack1_drop(target)
	return (target.scanlevel=="quick" or target.scanlevel=="veryquick")
	 and {{}}
	 or {{},{"--payload=empty","--out-range=s1<d1","--lua-desync=pktmod:"..TTL_MOD[target.l3proto].."1"}}
end

local function curl_standard_basic_http(target, working, param)
	if param.proto~="http" or param.v.NOTEST.BASIC_HTTP then return end
	print_script_name()

	for i, s in ipairs{'http_hostcase','http_hostcase:spell=hoSt','http_domcase','http_methodeol','http_unixeol'}
	do
		strategy_curl_single_tester(target, working, {PAYLOAD_FILTER[param.proto], "--lua-desync="..s})
	end
end
local function curl_standard_misc(target, working, param)
	if not (param.proto=="http" and not param.v.NOTEST.MISC_HTTP or
		(param.proto=="https_12" or param.proto=="https_13") and not param.v.NOTEST.MISC_HTTPS)
	then
		return
	end
	print_script_name()

	local ok=false
	local splits = param.proto=="http" and {"0,method+2","0,midsld"} or {"0,1","0,midsld"}
	for i,rep in ipairs({1,20,100,260}) do
		for j,pos in ipairs(splits) do
			-- send starting bytes of original payload
			ok = strategy_curl_single_tester(target, working, {PAYLOAD_FILTER[param.proto], "--lua-desync=tcpseg:pos="..pos..":ip_id=rnd:repeats="..rep}) or ok
		end
		if ok and target.scanlevel~="force" then break end
	end
end
local function curl_standard_oob(target, working, param)
	if not (param.proto=="http" and not param.v.NOTEST.OOB_HTTP or
		(param.proto=="https_12" or param.proto=="https_13") and not param.v.NOTEST.OOB_HTTPS)
	then
		return
	end
	print_script_name()

	for i,urp in ipairs({'b',0,2}) do
		strategy_curl_single_tester(target, working, {"--in-range=-s1","--lua-desync=oob:urp="..urp})
	end
end
local function curl_standard_multi(target, working, param)
	if not (param.proto=="http" and not param.v.NOTEST.MULTI_HTTP or
		(param.proto=="https_12" or param.proto=="https_13") and not param.v.NOTEST.MULTI_HTTPS)
	then
		return
	end
	print_script_name()

	curl_standard_rt_init(param)

	local splits = curl_standard_splits(target,param)
	for n, wss in ipairs({{},WSSIZE_MOD}) do
		local ok_any=false
		if #wss>0 then
			-- single wssize
			local ok=strategy_curl_single_tester(target,working,wss)
			if ok and target.scanlevel~="force" then
				break
			end
			ok_any = ok_any or ok
		end
		for i,splitf in ipairs({"multisplit", param.v.MULTIDISORDER}) do
			local ok=false
			for j,pos in ipairs(splits) do
				ok = strategy_curl_single_tester(target, working,
				 array_append(wss, PAYLOAD_FILTER[param.proto], "--lua-desync="..splitf..":pos="..pos)
				) or ok
			end
			if ok and target.scanlevel~="force" and #wss==0 then
				-- do not need more complex tests with splitf
				param.skip[splitf]=true
			end
			ok_any = ok_any or ok
		end
		if param.proto~="https_12" or param.v.NOTEST.WSSIZE or ok_any and target.scanlevel~="force" then
			-- wssize is useful only for tls 1.2
			break
		end
	end
end
local function curl_standard_seqovl_http(target, working, param)
	local pat, patblob

	if param.v.SEQOVL_PATTERN_HTTP then
		pat = "seqovl_pat"
		patblob = {"--blob="..pat..":@"..param.v.SEQOVL_PATTERN_HTTP}
	else
		pat = "fake_default_http"
		patblob = {}
	end

	strategy_curl_single_tester(target, working, {PAYLOAD_FILTER[param.proto],"--lua-desync=tcpseg:pos=0,-1:seqovl=1","--lua-desync=drop"})
	strategy_curl_single_tester(target, working, array_append(patblob, PAYLOAD_FILTER[param.proto],"--lua-desync=tcpseg:pos=0,-1:seqovl=#"..pat..":seqovl_pattern="..pat,"--lua-desync=drop"))

	local ok=false
	for i,pos in ipairs{"method+2","method+2,midsld"} do
		ok = strategy_curl_single_tester(target, working, {PAYLOAD_FILTER[param.proto],"--lua-desync=multisplit:pos="..pos..":seqovl=1"}) or ok
		ok = strategy_curl_single_tester(target, working, array_append(patblob, PAYLOAD_FILTER[param.proto],"--lua-desync=multisplit:pos="..pos..":seqovl=#"..pat..":seqovl_pattern="..pat)) or ok
		if ok and target.scanlevel~="force" then break end
	end
	ok=false
	for i,pos in ipairs{{"method+1","method+2"},{"midsld-1","midsld"},{"method+1","method+2,midsld"}} do
		ok = strategy_curl_single_tester(target, working, {PAYLOAD_FILTER[param.proto],"--lua-desync="..param.v.MULTIDISORDER..":pos="..pos[2]..":seqovl="..pos[1]}) or ok
		ok = strategy_curl_single_tester(target, working, array_append(patblob, PAYLOAD_FILTER[param.proto],"--lua-desync="..param.v.MULTIDISORDER..":pos="..pos[2]..":seqovl="..pos[1]..":seqovl_pattern="..pat)) or ok
		if ok and target.scanlevel~="force" then break end
	end
end
local function curl_standard_seqovl_https(target, working, param)
	local pat, patblob
	if param.v.SEQOVL_PATTERN_HTTPS then
		pat = "seqovl_pat"
		patblob = {"--blob="..pat..":@"..param.v.SEQOVL_PATTERN_HTTPS}
	else
		pat = "fake_default_tls"
		patblob = {}
	end
	local rnd_mod={"--lua-init="..pat.."=tls_mod("..pat..",'rnd')"}
	local padencap_mod={"--lua-desync=luaexec:code=desync.patmod=tls_mod("..pat..",'rnd,dupsid,padencap',desync.reasm_data)"}

	for n, wss in ipairs({{},WSSIZE_MOD}) do
		local ok_any=false

		ok_any = strategy_curl_single_tester(target, working, array_append(wss,PAYLOAD_FILTER[param.proto],"--lua-desync=tcpseg:pos=0,-1:seqovl=1","--lua-desync=drop")) or ok_any
		ok_any = strategy_curl_single_tester(target, working, array_append(patblob,rnd_mod,wss,PAYLOAD_FILTER[param.proto],"--lua-desync=tcpseg:pos=0,-1:seqovl=#"..pat..":seqovl_pattern="..pat,"--lua-desync=drop")) or ok_any
		ok_any = strategy_curl_single_tester(target, working, array_append(patblob,wss,PAYLOAD_FILTER[param.proto],padencap_mod,"--lua-desync=tcpseg:pos=0,-1:seqovl=#patmod:seqovl_pattern=patmod","--lua-desync=drop")) or ok_any

		local ok=false
		for i,pos in ipairs{"10","10,sniext+1","10,midsld"} do
			ok = strategy_curl_single_tester(target, working, array_append(wss,PAYLOAD_FILTER[param.proto],"--lua-desync=multisplit:pos="..pos..":seqovl=1")) or ok
			ok = strategy_curl_single_tester(target, working, array_append(patblob,rnd_mod,wss,PAYLOAD_FILTER[param.proto],"--lua-desync=multisplit:pos="..pos..":seqovl=#"..pat..":seqovl_pattern="..pat)) or ok
			ok = strategy_curl_single_tester(target, working, array_append(patblob,wss,PAYLOAD_FILTER[param.proto],padencap_mod,"--lua-desync=multisplit:pos="..pos..":seqovl=#patmod:seqovl_pattern=patmod")) or ok
			if ok and target.scanlevel~="force" then break end
		end
		ok_any = ok_any or ok

		ok=false
		for i,pos in ipairs{{"1","2"},{"sniext","sniext+1"},{"sniext+3","sniext+4"},{"midsld-1","midsld"},{"1","2,midsld"}} do
			ok = strategy_curl_single_tester(target, working, array_append(wss,PAYLOAD_FILTER[param.proto],"--lua-desync="..param.v.MULTIDISORDER..":pos="..pos[2]..":seqovl="..pos[1])) or ok
			ok = strategy_curl_single_tester(target, working, array_append(patblob,rnd_mod,wss,PAYLOAD_FILTER[param.proto],"--lua-desync="..param.v.MULTIDISORDER..":pos="..pos[2]..":seqovl="..pos[1]..":seqovl_pattern="..pat)) or ok
			if ok and target.scanlevel~="force" then break end
		end
		ok_any = ok_any or ok

		if param.proto~="https_12" or param.v.NOTEST.WSSIZE or ok_any and target.scanlevel~="force" then
			-- wssize is useful only for tls 1.2
			break
		end
	end
end
local function curl_standard_seqovl(target, working, param)
	curl_standard_proto_fork(target, working, param, param.v.NOTEST.SEQOVL_HTTP, param.v.NOTEST.SEQOVL_HTTPS, curl_standard_seqovl_http, curl_standard_seqovl_https)
end
local function curl_standard_syndata_http(target, working, param)
	local blob, blob_name
	if param.v.FAKE_HTTP then
		blob_name = "synfake"
		blob = {"--blob="..blob_name..":@"..param.v.FAKE_HTTP}
	else
		blob_name = "fake_default_http"
		blob = {}
	end

	strategy_curl_single_tester(target, working, {"--lua-desync=syndata"})
	strategy_curl_single_tester(target, working, array_append(blob,"--lua-desync=syndata:blob="..blob_name))

	for i,splitf in ipairs({"multisplit", param.v.MULTIDISORDER}) do
		strategy_curl_single_tester(target, working, {"--lua-desync=syndata",PAYLOAD_FILTER[param.proto],"--lua-desync="..splitf})
		strategy_curl_single_tester(target, working, array_append(blob,"--lua-desync=syndata:blob="..blob_name,PAYLOAD_FILTER[param.proto],"--lua-desync="..splitf))
	end
end
local function curl_standard_syndata_https(target, working, param)
	local blob, blob_name
	if param.v.FAKE_HTTPS then
		blob_name = "synfake"
		blob = {"--blob="..blob_name..":@"..param.v.FAKE_HTTPS}
	else
		blob_name = "fake_default_tls"
		blob = {}
	end

	for n, wss in ipairs({{},WSSIZE_MOD}) do
		local ok=false
		ok = strategy_curl_single_tester(target, working, array_append(wss,"--lua-desync=syndata")) or ok
		ok = strategy_curl_single_tester(target, working, array_append(wss,"--lua-desync=syndata:blob=0x1603")) or ok
		ok = strategy_curl_single_tester(target, working, array_append(blob,wss,"--lua-desync=syndata:blob="..blob_name..":tls_mod=rnd,dupsid,rndsni")) or ok
		ok = strategy_curl_single_tester(target, working, array_append(blob,wss,"--lua-desync=syndata:blob="..blob_name..":tls_mod=rnd,dupsid,sni=google.com")) or ok
		for i,splitf in ipairs({"multisplit", param.v.MULTIDISORDER}) do
			ok = strategy_curl_single_tester(target, working, array_append(wss,"--lua-desync=syndata","--lua-desync="..splitf)) or ok
			ok = strategy_curl_single_tester(target, working, array_append(wss,"--lua-desync=syndata:blob=0x1603","--lua-desync="..splitf)) or ok
			ok = strategy_curl_single_tester(target, working, array_append(blob,wss,"--lua-desync=syndata:blob="..blob_name..":tls_mod=rnd,dupsid,rndsni","--lua-desync="..splitf)) or ok
			ok = strategy_curl_single_tester(target, working, array_append(blob,wss,"--lua-desync=syndata:blob="..blob_name..":tls_mod=rnd,dupsid,sni=google.com","--lua-desync="..splitf)) or ok
		end
		if param.proto~="https_12" or param.v.NOTEST.WSSIZE or ok and target.scanlevel~="force" then
			-- wssize is useful only for tls 1.2
			break
		end
	end
end
local function curl_standard_syndata(target, working, param)
	curl_standard_proto_fork(target, working, param, param.v.NOTEST.SYNDATA_HTTP, param.v.NOTEST.SYNDATA_HTTPS, curl_standard_syndata_http, curl_standard_syndata_https)
end
local function curl_standard_fake_http(target, working, param)
	local fake, blob
	if param.v.FAKE_HTTP then
		fake = "fake_http"
		blob = {"--blob="..fake..":@"..param.v.FAKE_HTTP}
	else
		fake = "fake_default_http"
		blob = {}
	end

	local ok_any
	local ok=false
	for ttl=param.v.MIN_TTL,param.v.MAX_TTL do
		for i,ff in ipairs({fake,"0x00000000"}) do
			for j,f in ipairs(curl_standard_ack1_drop(target)) do
				ok = strategy_curl_single_tester(target, working, array_append(blob,
				  PAYLOAD_FILTER[param.proto],
				  string.format("--lua-desync=fake:blob=%s:%s%s:repeats=%u",ff,TTL_MOD[target.l3proto],ttl,param.v.FAKE_REPEATS),f))
				 or ok
				if ok and target.scanlevel~="force" then break end
			end
		end
		if ok then break end
	end
	ok_any = ok

	ok = false
	for i,fooling in ipairs(param.v.foolings_tcp[target.l3proto]) do
		for j,ff in ipairs({fake,"0x00000000"}) do
			ok = strategy_curl_single_tester(target, working, array_append(blob,
			  PAYLOAD_FILTER[param.proto],
			  string.format("--lua-desync=fake:blob=%s:%s:repeats=%u",ff,fooling,param.v.FAKE_REPEATS)))
			 or ok
			if string.find(fooling,"tcp_md5",1,true) then
				ok = strategy_curl_single_tester(target, working, array_append(blob,
				  PAYLOAD_FILTER[param.proto],
				  string.format("--lua-desync=fake:blob=%s:%s:repeats=%u",ff,fooling,param.v.FAKE_REPEATS),
				  "--payload=empty","--out-range=<s1","--lua-desync=send:"..param.v.TCP_MD5))
				 or ok
			end
			if target.scanlevel=="veryquick" and ok then goto endfool end
		end
	end
::endfool::
	ok_any = ok_any or ok

	ok = false
	for delta=param.v.MIN_AUTOTTL_DELTA,param.v.MAX_AUTOTTL_DELTA do
		for i,ff in ipairs({fake,"0x00000000"}) do
			for j,f in ipairs(curl_standard_ack1_drop(target)) do
				ok = strategy_curl_single_tester(target, working, array_append(blob,
				  PAYLOAD_FILTER[param.proto],
				  string.format("--lua-desync=fake:blob=%s:%s%s,%s:repeats=%u",ff,AUTOTTL_MOD[target.l3proto],delta,param.v.AUTOTTL_RANGE,param.v.FAKE_REPEATS),
				  f))
				 or ok
				if ok and target.scanlevel~="force" then break end
			end
		end
		if target.scanlevel=="veryquick" and ok then break end
	end
	ok_any = ok_any or ok

	if ok_any and target.scanlevel~="force" then
		-- do not need more complex tests with fake
		param.skip["fake"]=true
	end
end
local function curl_standard_fake_https(target, working, param)
	local fake, blob
	if param.v.FAKE_HTTPS then
		fake = "fake_tls"
		blob = {"--blob="..fake..":@"..param.v.FAKE_HTTPS}
	else
		fake = "fake_default_tls"
		blob = {}
	end

	local function vary_(pre, fool, post)
		local stratos={
			{string.format("--lua-desync=fake:blob=%s:%s:repeats=%s",fake,fool,param.v.FAKE_REPEATS)},
			{string.format("--lua-desync=fake:blob=0x00000000:%s:repeats=%s",fool,param.v.FAKE_REPEATS)},
			{string.format("--lua-desync=fake:blob=0x00000000:%s:repeats=%s",fool,param.v.FAKE_REPEATS),
			 string.format("--lua-desync=fake:blob=%s:%s:repeats=%s",fake,fool,param.v.FAKE_REPEATS)},
			{string.format("--lua-desync=multisplit:blob=%s:%s:pos=2:nodrop:repeats=%s",fake,fool,param.v.FAKE_REPEATS)},
			{string.format("--lua-desync=fake:blob=%s:%s:tls_mod=rnd,dupsid,padencap:repeats=%s",fake,fool,param.v.FAKE_REPEATS)}
		}
		local ok=false
		for i,strato in ipairs(stratos) do
			ok = strategy_curl_single_tester(target, working, array_append(blob,pre,PAYLOAD_FILTER[param.proto],strato,post)) or ok
			if ok and target.scanlevel=="veryquick" then break end
		end
		return ok
	end
	local function vary(pre, fool, post)
		local post_fixed = post or {}
		local ok=false
		ok = vary_(pre, fool, post_fixed) or ok
		if ok and target.scanlevel=="veryquick" then return ok end
		if string.find(fool,"tcp_md5",1,true) then
			ok = vary_(pre, fool,
			 array_append(post_fixed,"--payload=empty","--out-range=<s1","--lua-desync=send:"..param.v.TCP_MD5))
			 or ok
		end
		return ok
	end

	for n, wss in ipairs({{},WSSIZE_MOD}) do
		local ok_any

		local ok=false
		for ttl=param.v.MIN_TTL,param.v.MAX_TTL do
			for j,f in ipairs(curl_standard_ack1_drop(target)) do
				ok = vary(wss,TTL_MOD[target.l3proto]..ttl,f) or ok
				if ok and target.scanlevel~="force" then break end
			end
			if ok then break end
		end
		ok_any = ok

		ok = false
		for i,fooling in ipairs(param.v.foolings_tcp[target.l3proto]) do
			ok = vary(wss,fooling) or ok
			if target.scanlevel=="veryquick" and ok then break end
		end
		ok_any = ok_any or ok

		ok = false
		for delta=param.v.MIN_AUTOTTL_DELTA,param.v.MAX_AUTOTTL_DELTA do
			for j,f in ipairs(curl_standard_ack1_drop(target)) do
				ok = vary(wss,string.format("%s%u,%s",AUTOTTL_MOD[target.l3proto],delta,param.v.AUTOTTL_RANGE),f) or ok
				if ok and target.scanlevel~="force" then break end
			end
			if target.scanlevel=="veryquick" and ok then break end
		end
		ok_any = ok_any or ok

		if ok_any and target.scanlevel~="force" and #wss==0 then
			-- do not need more complex tests with fake
			param.skip["fake"]=true
		end
		if param.proto~="https_12" or param.v.NOTEST.WSSIZE or ok_any and target.scanlevel~="force" then
			-- wssize is useful only for tls 1.2
			break
		end
	end
end
local function curl_standard_fake(target, working, param)
	curl_standard_proto_fork(target, working, param, param.v.NOTEST.FAKE_HTTP, param.v.NOTEST.FAKE_HTTPS, curl_standard_fake_http, curl_standard_fake_https)
end
local function curl_standard_faked_splitfs(target,param)
	local splitfs={}
	-- do not test fakedsplit if multisplit works
	if not param.skip["multisplit"] or target.scanlevel=="force" then
		table.insert(splitfs,"fakedsplit")
	else
		print(CHECKER_ANSI.GREEN.."skipped fakedsplit because multisplit succeeded"..CHECKER_ANSI.RESET)
	end
	-- do not test fakeddisorder if multidisorder works
	if not param.skip[param.v.MULTIDISORDER] or target.scanlevel=="force" then
		table.insert(splitfs,"fakeddisorder")
	else
		print(CHECKER_ANSI.GREEN.."skipped fakeddisorder because multidisorder succeeded"..CHECKER_ANSI.RESET)
	end
	return splitfs
end
local function curl_standard_faked(target, working, param)
	if not (param.proto=="http" and not param.v.NOTEST.FAKED_HTTP or
		(param.proto=="https_12" or param.proto=="https_13") and not param.v.NOTEST.FAKED_HTTPS)
	then
		return
	end
	print_script_name()
	curl_standard_rt_init(param)

	local splitfs=curl_standard_faked_splitfs(target,param)
	if #splitfs==0 then return end

	local patblob, patp
	local patfile = param.proto=="http" and param.v.FAKED_PATTERN_HTTP or param.v.FAKED_PATTERN_HTTPS
	if patfile then
		patp, patblob = ":pattern=faked_pat", {"--blob=faked_pat"..":@"..patfile}
	else
		patp, patblob = "", {}
	end

	for n, wss in ipairs({{},WSSIZE_MOD}) do
		local ok_any = false
		for i,splitf in ipairs(splitfs) do

			local ok=false
			for ttl=param.v.MIN_TTL,param.v.MAX_TTL do
				for j,f in ipairs(curl_standard_ack1_drop(target)) do
					ok = strategy_curl_single_tester(target, working, array_append(patblob,wss,
					  PAYLOAD_FILTER[param.proto],
					  string.format("--lua-desync=%s%s:%s%s:repeats=%u",splitf,patp,TTL_MOD[target.l3proto],ttl,param.v.FAKE_REPEATS),
					  f))
					 or ok
					if ok and target.scanlevel~="force" then break end
				end
				if ok then break end
			end
			ok_any = ok_any or ok

			ok = false
			for i,fooling in ipairs(param.v.foolings_tcp[target.l3proto]) do
				ok = strategy_curl_single_tester(target, working, array_append(patblob,wss,
				  PAYLOAD_FILTER[param.proto],
				  string.format("--lua-desync=%s%s:%s:repeats=%u",splitf,patp,fooling,param.v.FAKE_REPEATS)))
				 or ok
				if string.find(fooling,"tcp_md5",1,true) then
					ok = strategy_curl_single_tester(target, working, array_append(patblob,wss,
					  PAYLOAD_FILTER[param.proto],
					  string.format("--lua-desync=%s%s:%s:repeats=%u",splitf,patp,fooling,param.v.FAKE_REPEATS),
					  "--payload=empty","--out-range=<s1","--lua-desync=send:"..param.v.TCP_MD5))
					 or ok
				end
				if target.scanlevel=="veryquick" and ok then break end
			end
			ok_any = ok_any or ok

			ok = false
			for delta=param.v.MIN_AUTOTTL_DELTA,param.v.MAX_AUTOTTL_DELTA do
				for j,f in ipairs(curl_standard_ack1_drop(target)) do
					ok = strategy_curl_single_tester(target, working, array_append(patblob,wss,
					  PAYLOAD_FILTER[param.proto],
					  string.format("--lua-desync=%s%s:%s%u,%s:repeats=%u",splitf,patp,AUTOTTL_MOD[target.l3proto],delta,param.v.AUTOTTL_RANGE,param.v.FAKE_REPEATS),
					  f))
					 or ok
					if ok and target.scanlevel~="force" then break end
				end
				if ok and target.scanlevel=="veryquick" then break end
			end
			ok_any = ok_any or ok

			if ok_any and target.scanlevel~="force" and #wss==0 then
				-- do not need more complex tests with splitf
				param.skip[splitf]=true
			end
		end
		if param.proto~="https_12" or param.v.NOTEST.WSSIZE or ok_any and target.scanlevel~="force" then
			-- wssize is useful only for tls 1.2
			break
		end
	end
end
local function curl_standard_hostfake(target, working, param)
	if not (param.proto=="http" and not param.v.NOTEST.HOSTFAKE_HTTP or
		(param.proto=="https_12" or param.proto=="https_13") and not param.v.NOTEST.HOSTFAKE_HTTPS)
	then
		return
	end
	print_script_name()
	curl_standard_rt_init(param)

	local function vary_(pre, fool, post)
		local host=param.v.HOSTFAKE and "host="..param.v.HOSTFAKE..":" or ""
		local base=string.format("--lua-desync=hostfakesplit:%s%s:repeats=%s",host,fool,param.v.FAKE_REPEATS)
		local ok=false
		for j,strato in ipairs(HOSTFAKE_MOD) do
			ok = strategy_curl_single_tester(target, working, array_append(pre,PAYLOAD_FILTER[param.proto],base..strato,post)) or ok
			if ok and target.scanlevel=="veryquick" then break end
		end
		return ok
	end
	local function vary(pre, fool, post)
		local post_fixed = post or {}
		local ok=false
		ok = vary_(pre, fool, post_fixed) or ok
		if ok and target.scanlevel=="veryquick" then return ok end
		if string.find(fool,"tcp_md5",1,true) then
			ok = vary_(pre, fool,
			 array_append(post_fixed,"--payload=empty","--out-range=<s1","--lua-desync=send:"..param.v.TCP_MD5))
			 or ok
		end
		return ok
	end

	for n, wss in ipairs({{},WSSIZE_MOD}) do
		local ok_any

		local ok=false
		for ttl=param.v.MIN_TTL,param.v.MAX_TTL do
			for j,f in ipairs(curl_standard_ack1_drop(target)) do
				ok = vary(wss,TTL_MOD[target.l3proto]..ttl,f) or ok
				if ok and target.scanlevel~="force" then break end
			end
			if ok then break end
		end
		ok_any = ok

		ok = false
		for i,fooling in ipairs(param.v.foolings_tcp[target.l3proto]) do
			ok = vary(wss,fooling) or ok
			if target.scanlevel=="veryquick" and ok then break end
		end
		ok_any = ok_any or ok

		ok = false
		for delta=param.v.MIN_AUTOTTL_DELTA,param.v.MAX_AUTOTTL_DELTA do
			for j,f in ipairs(curl_standard_ack1_drop(target)) do
				ok = vary(wss,string.format("%s%u,%s",AUTOTTL_MOD[target.l3proto],delta,param.v.AUTOTTL_RANGE),f) or ok
				if ok and target.scanlevel~="force" then break end
			end
			if target.scanlevel=="veryquick" and ok then break end
		end
		ok_any = ok_any or ok

		if ok_any and target.scanlevel~="force" and #wss==0 then
			-- do not need more complex tests with hostfake
			param.skip["hostfake"]=true
		end
		if param.proto~="https_12" or param.v.NOTEST.WSSIZE or ok_any and target.scanlevel~="force" then
			-- wssize is useful only for tls 1.2
			break
		end
	end
end
local function curl_standard_multi_splitfs(target,param)
	local splitfs={}
	-- do not test fakedsplit if multisplit works
	if not param.skip["multisplit"] or target.scanlevel=="force" then
		table.insert(splitfs,"multisplit")
	else
		print(CHECKER_ANSI.GREEN.."skipped tests with multisplit because multisplit alone succeeded"..CHECKER_ANSI.RESET)
	end
	-- do not test fakeddisorder if multidisorder works
	if not param.skip[param.v.MULTIDISORDER] or target.scanlevel=="force" then
		table.insert(splitfs,param.v.MULTIDISORDER)
	else
		print(CHECKER_ANSI.GREEN.."skipped tests with "..param.v.MULTIDISORDER.." because "..param.v.MULTIDISORDER.." alone succeeded"..CHECKER_ANSI.RESET)
	end
	return splitfs
end
local function curl_standard_fake_multi_http(target, working, param)
	local splitfs = curl_standard_multi_splitfs(target,param)
	if #splitfs==0 then
		print("skipped because all split functions succeeded alone")
		return
	end

	local fake, blob
	if param.v.FAKE_HTTP then
		fake = "fake_http"
		blob = {"--blob="..fake..":@"..param.v.FAKE_HTTP}
	else
		fake = "fake_default_http"
		blob = {}
	end

	local splits = curl_standard_splits(target,param)
	for n,splitf in ipairs(splitfs) do
		local ok=false
		for ttl=param.v.MIN_TTL,param.v.MAX_TTL do
			for m,split in ipairs(splits) do
				for i,ff in ipairs({fake,"0x00000000"}) do
					for j,f in ipairs(curl_standard_ack1_drop(target)) do
						ok = strategy_curl_single_tester(target, working, array_append(blob,
						  PAYLOAD_FILTER[param.proto],
						  string.format("--lua-desync=fake:blob=%s:%s%s:repeats=%u",ff,TTL_MOD[target.l3proto],ttl,param.v.FAKE_REPEATS),
						  string.format("--lua-desync=%s:pos=%s",splitf,split),
						  f))
						 or ok
						if ok and target.scanlevel~="force" then break end
					end
					if target.scanlevel=="veryquick" and ok then goto endttl end
				end
			end
			if ok then break end
		end
::endttl::

		ok = false
		for i,fooling in ipairs(param.v.foolings_tcp[target.l3proto]) do
			for m,split in ipairs(splits) do
				for j,ff in ipairs({fake,"0x00000000"}) do
					ok = strategy_curl_single_tester(target, working, array_append(blob,
					  PAYLOAD_FILTER[param.proto],
					  string.format("--lua-desync=fake:blob=%s:%s:repeats=%u",ff,fooling,param.v.FAKE_REPEATS),
					  string.format("--lua-desync=%s:pos=%s",splitf,split)))
					 or ok
					if string.find(fooling,"tcp_md5",1,true) then
						ok = strategy_curl_single_tester(target, working, array_append(blob,
						  PAYLOAD_FILTER[param.proto],
						  string.format("--lua-desync=fake:blob=%s:%s:repeats=%u",ff,fooling,param.v.FAKE_REPEATS),
						  string.format("--lua-desync=%s:pos=%s",splitf,split),
						  "--payload=empty","--out-range=<s1","--lua-desync=send:"..param.v.TCP_MD5))
						 or ok
					end
					if target.scanlevel=="veryquick" and ok then goto endfool end
				end
			end
		end
::endfool::

		ok = false
		for delta=param.v.MIN_AUTOTTL_DELTA,param.v.MAX_AUTOTTL_DELTA do
			for m,split in ipairs(splits) do
				for i,ff in ipairs({fake,"0x00000000"}) do
					for j,f in ipairs(curl_standard_ack1_drop(target)) do
						ok = strategy_curl_single_tester(target, working, array_append(blob,
						  PAYLOAD_FILTER[param.proto],
						  string.format("--lua-desync=fake:blob=%s:%s%u,%s:repeats=%u",ff,AUTOTTL_MOD[target.l3proto],delta,param.v.AUTOTTL_RANGE,param.v.FAKE_REPEATS),
						  string.format("--lua-desync=%s:pos=%s",splitf,split),
						  f))
						 or ok
						if ok and target.scanlevel~="force" then break end
					end
				end
				if target.scanlevel=="veryquick" and ok then goto endauto end
			end
		end
::endauto::
	end
end
local function curl_standard_fake_multi_https(target, working, param)
	local splitfs = curl_standard_multi_splitfs(target,param)
	if #splitfs==0 then return end

	local fake, blob
	if param.v.FAKE_HTTPS then
		fake = "fake_tls"
		blob = {"--blob="..fake..":@"..param.v.FAKE_HTTPS}
	else
		fake = "fake_default_tls"
		blob = {}
	end

	local function vary_(pre, fool, splitf, split, post)
		local stratos={
			{string.format("--lua-desync=fake:blob=%s:%s:repeats=%s",fake,fool,param.v.FAKE_REPEATS)},
			{string.format("--lua-desync=fake:blob=0x00000000:%s:repeats=%s",fool,param.v.FAKE_REPEATS)},
			{string.format("--lua-desync=fake:blob=0x00000000:%s:repeats=%s",fool,param.v.FAKE_REPEATS),
			 string.format("--lua-desync=fake:blob=%s:%s:repeats=%s",fake,fool,param.v.FAKE_REPEATS)},
			{string.format("--lua-desync=multisplit:blob=%s:%s:pos=2:nodrop:repeats=%s",fake,fool,param.v.FAKE_REPEATS)},
			{string.format("--lua-desync=fake:blob=%s:%s:tls_mod=rnd,dupsid,padencap:repeats=%s",fake,fool,param.v.FAKE_REPEATS)}
		}
		local ok=false
		for i,strato in ipairs(stratos) do
			ok = strategy_curl_single_tester(target, working,
			 array_append(blob,pre,PAYLOAD_FILTER[param.proto],strato,
			  string.format("--lua-desync=%s:pos=%s",splitf,split), post))
			 or ok
			if ok and target.scanlevel=="veryquick" then break end
		end
		return ok
	end
	local function vary(pre, fool, splitf, split, post)
		local post_fixed = post or {}
		local ok=false
		ok = vary_(pre, fool, splitf, split, post_fixed) or ok
		if ok and target.scanlevel=="veryquick" then return ok end
		if string.find(fool,"tcp_md5",1,true) then
			ok = vary_(pre, fool, splitf, split,
			 array_append(post_fixed,"--payload=empty","--out-range=<s1","--lua-desync=send:"..param.v.TCP_MD5))
			 or ok
		end
		return ok
	end

	local splits = curl_standard_splits(target,param)
	for n, wss in ipairs({{},WSSIZE_MOD}) do
		local ok_any=false
		for n,splitf in ipairs(splitfs) do
			local ok=false
			for ttl=param.v.MIN_TTL,param.v.MAX_TTL do
				for m,split in ipairs(splits) do
					for j,f in ipairs(curl_standard_ack1_drop(target)) do
						ok = vary(wss,TTL_MOD[target.l3proto]..ttl,splitf,split,f) or ok
						if ok and target.scanlevel~="force" then goto endttl end
					end
				end
				if ok then break end
			end
::endttl::
			ok_any = ok_any or ok

			ok = false
			for i,fooling in ipairs(param.v.foolings_tcp[target.l3proto]) do
				for m,split in ipairs(splits) do
					ok = vary(wss,fooling,splitf,split) or ok
					if target.scanlevel=="veryquick" and ok then goto endfool end
				end
			end
::endfool::
			ok_any = ok_any or ok

			ok = false
			for delta=param.v.MIN_AUTOTTL_DELTA,param.v.MAX_AUTOTTL_DELTA do
				for m,split in ipairs(splits) do
					for j,f in ipairs(curl_standard_ack1_drop(target)) do
						ok = vary(wss,string.format("%s%u,%s",AUTOTTL_MOD[target.l3proto],delta,param.v.AUTOTTL_RANGE),splitf,split,f) or ok
						if ok and target.scanlevel~="force" then break end
					end
					if target.scanlevel=="veryquick" and ok then goto endauto end
				end
			end
::endauto::
			ok_any = ok_any or ok
		end

		if param.proto~="https_12" or param.v.NOTEST.WSSIZE or ok_any and target.scanlevel~="force" then
			-- wssize is useful only for tls 1.2
			break
		end
	end
end
local function curl_standard_fake_multi(target, working, param)
	curl_standard_proto_fork(target, working, param, param.v.NOTEST.FAKE_MULTI_HTTP, param.v.NOTEST.FAKE_MULTI_HTTPS, curl_standard_fake_multi_http, curl_standard_fake_multi_https)
end
local function curl_standard_fake_faked_http(target, working, param)
	local splitfs = curl_standard_faked_splitfs(target,param)
	if #splitfs==0 then return end

	local fake, blob
	if param.v.FAKE_HTTP then
		fake = "fake_http"
		blob = {"--blob="..fake..":@"..param.v.FAKE_HTTP}
	else
		fake = "fake_default_http"
		blob = {}
	end

	local patblob, patp
	if param.v.FAKED_PATTERN_HTTP then
		patp, patblob = ":pattern=faked_pat", {"--blob=faked_pat"..":@"..param.v.FAKED_PATTERN_HTTP}
	else
		patp, patblob = "", {}
	end

	local splits = curl_standard_splits(target,param)
	for n,splitf in ipairs(splitfs) do
		local ok=false
		for ttl=param.v.MIN_TTL,param.v.MAX_TTL do
			for m,split in ipairs(splits) do
				for i,ff in ipairs({fake,"0x00000000"}) do
					for j,f in ipairs(curl_standard_ack1_drop(target)) do
						ok = strategy_curl_single_tester(target, working, array_append(blob,patblob,
						  PAYLOAD_FILTER[param.proto],
						  string.format("--lua-desync=fake:blob=%s:%s%s:repeats=%u",ff,TTL_MOD[target.l3proto],ttl,param.v.FAKE_REPEATS),
						  string.format("--lua-desync=%s:pos=%s%s:%s%s:repeats=%u",splitf,split,patp,TTL_MOD[target.l3proto],ttl,param.v.FAKE_REPEATS),
						  f))
						 or ok
						if ok and target.scanlevel~="force" then break end
					end
					if target.scanlevel=="veryquick" and ok then goto endttl end
				end
			end
			if ok then break end
		end
::endttl::

		ok = false
		for i,fooling in ipairs(param.v.foolings_tcp[target.l3proto]) do
			for m,split in ipairs(splits) do
				for j,ff in ipairs({fake,"0x00000000"}) do
					ok = strategy_curl_single_tester(target, working, array_append(blob,patblob,
					  PAYLOAD_FILTER[param.proto],
					  string.format("--lua-desync=fake:blob=%s:%s:repeats=%u",ff,fooling,param.v.FAKE_REPEATS),
					  string.format("--lua-desync=%s:pos=%s",splitf,split)))
					 or ok
					if string.find(fooling,"tcp_md5",1,true) then
						ok = strategy_curl_single_tester(target, working, array_append(blob,patblob,
						  PAYLOAD_FILTER[param.proto],
						  string.format("--lua-desync=fake:blob=%s:%s:repeats=%u",ff,fooling,param.v.FAKE_REPEATS),
						  string.format("--lua-desync=%s:pos=%s%s:%s:repeats=%u",splitf,split,patp,fooling,param.v.FAKE_REPEATS),
						  "--payload=empty","--out-range=<s1","--lua-desync=send:"..param.v.TCP_MD5))
						 or ok
					end
					if target.scanlevel=="veryquick" and ok then goto endfool end
				end
			end
		end
::endfool::

		ok = false
		for delta=param.v.MIN_AUTOTTL_DELTA,param.v.MAX_AUTOTTL_DELTA do
			for m,split in ipairs(splits) do
				for i,ff in ipairs({fake,"0x00000000"}) do
					for j,f in ipairs(curl_standard_ack1_drop(target)) do
						ok = strategy_curl_single_tester(target, working, array_append(blob,patblob,
						  PAYLOAD_FILTER[param.proto],
						  string.format("--lua-desync=fake:blob=%s:%s%u,%s:repeats=%u",ff,AUTOTTL_MOD[target.l3proto],delta,param.v.AUTOTTL_RANGE,param.v.FAKE_REPEATS),
						  string.format("--lua-desync=%s:pos=%s%s:%s%u,%s:repeats=%u",splitf,split,patp,AUTOTTL_MOD[target.l3proto],delta,param.v.AUTOTTL_RANGE,param.v.FAKE_REPEATS),
						  f))
						 or ok
						if ok and target.scanlevel~="force" then break end
					end
				end
				if target.scanlevel=="veryquick" and ok then goto endauto end
			end
		end
::endauto::
	end
end
local function curl_standard_fake_faked_https(target, working, param)
	local splitfs = curl_standard_faked_splitfs(target,param)
	if #splitfs==0 then return end

	local fake, blob
	if param.v.FAKE_HTTPS then
		fake = "fake_tls"
		blob = {"--blob="..fake..":@"..param.v.FAKE_HTTPS}
	else
		fake = "fake_default_tls"
		blob = {}
	end

	local patblob, patp
	if param.v.FAKED_PATTERN_HTTPS then
		patp, patblob = ":pattern=faked_pat", {"--blob=faked_pat"..":@"..param.v.FAKED_PATTERN_HTTPS}
	else
		patp, patblob = "", {}
	end

	local function vary_(pre, fool, splitf, split, post)
		local stratos={
			{string.format("--lua-desync=fake:blob=%s:%s:repeats=%s",fake,fool,param.v.FAKE_REPEATS)},
			{string.format("--lua-desync=fake:blob=0x00000000:%s:repeats=%s",fool,param.v.FAKE_REPEATS)},
			{string.format("--lua-desync=fake:blob=0x00000000:%s:repeats=%s",fool,param.v.FAKE_REPEATS),
			 string.format("--lua-desync=fake:blob=%s:%s:repeats=%s",fake,fool,param.v.FAKE_REPEATS)},
			{string.format("--lua-desync=multisplit:blob=%s:%s:pos=2:nodrop:repeats=%s",fake,fool,param.v.FAKE_REPEATS)},
			{string.format("--lua-desync=fake:blob=%s:%s:tls_mod=rnd,dupsid,padencap:repeats=%s",fake,fool,param.v.FAKE_REPEATS)}
		}
		local ok=false
		for i,strato in ipairs(stratos) do
			ok = strategy_curl_single_tester(target, working,
			 array_append(blob,patblob,pre,PAYLOAD_FILTER[param.proto],strato,
			  string.format("--lua-desync=%s:pos=%s",splitf,split),
			  string.format("--lua-desync=%s:pos=%s%s:%s:repeats=%u",splitf,split,patp,fool,param.v.FAKE_REPEATS),

			  post))
			 or ok
			if ok and target.scanlevel=="veryquick" then break end
		end
		return ok
	end
	local function vary(pre, fool, splitf, split, post)
		local post_fixed = post or {}
		local ok=false
		ok = vary_(pre, fool, splitf, split, post_fixed) or ok
		if ok and target.scanlevel=="veryquick" then return ok end
		if string.find(fool,"tcp_md5",1,true) then
			ok = vary_(pre, fool, splitf, split,
			 array_append(post_fixed,"--payload=empty","--out-range=<s1","--lua-desync=send:"..param.v.TCP_MD5))
			 or ok
		end
		return ok
	end

	local splits = curl_standard_splits(target,param)
	for n, wss in ipairs({{},WSSIZE_MOD}) do
		local ok_any=false
		for n,splitf in ipairs(splitfs) do
			local ok=false
			for ttl=param.v.MIN_TTL,param.v.MAX_TTL do
				for m,split in ipairs(splits) do
					for j,f in ipairs(curl_standard_ack1_drop(target)) do
						ok = vary(wss,TTL_MOD[target.l3proto]..ttl,splitf,split,f) or ok
						if ok and target.scanlevel~="force" then goto endttl end
					end
				end
				if ok then break end
			end
::endttl::
			ok_any = ok_any or ok

			ok = false
			for i,fooling in ipairs(param.v.foolings_tcp[target.l3proto]) do
				for m,split in ipairs(splits) do
					ok = vary(wss,fooling,splitf,split) or ok
					if target.scanlevel=="veryquick" and ok then goto endfool end
				end
			end
::endfool::
			ok_any = ok_any or ok

			ok = false
			for delta=param.v.MIN_AUTOTTL_DELTA,param.v.MAX_AUTOTTL_DELTA do
				for m,split in ipairs(splits) do
					for j,f in ipairs(curl_standard_ack1_drop(target)) do
						ok = vary(wss,string.format("%s%u,%s",AUTOTTL_MOD[target.l3proto],delta,param.v.AUTOTTL_RANGE),splitf,split,f) or ok
						if ok and target.scanlevel~="force" then break end
					end
					if target.scanlevel=="veryquick" and ok then goto endauto end
				end
			end
::endauto::
			ok_any = ok_any or ok
		end

		if param.proto~="https_12" or param.v.NOTEST.WSSIZE or ok_any and target.scanlevel~="force" then
			-- wssize is useful only for tls 1.2
			break
		end
	end
end
local function curl_standard_fake_faked(target, working, param)
	curl_standard_proto_fork(target, working, param, param.v.NOTEST.FAKE_FAKED_HTTP, param.v.NOTEST.FAKE_FAKED_HTTPS, curl_standard_fake_faked_http, curl_standard_fake_faked_https)
end
local function curl_standard_fake_hostfake(target, working, param)
	if not (param.proto=="http" and not param.v.NOTEST.FAKE_HOSTFAKE_HTTP or
		(param.proto=="https_12" or param.proto=="https_13") and not param.v.NOTEST.FAKE_HOSTFAKE_HTTPS)
	then
		return
	end
	print_script_name()
	curl_standard_rt_init(param)

	if param.skip["hostfake"] and target.scanlevel~="force" then
		print(CHECKER_ANSI.GREEN.."skipped because hostfake succeeded alone"..CHECKER_ANSI.RESET)
		return
	end

	local fake, blob
	if param.proto=="http" then
		if param.v.FAKE_HTTP then
			fake = "fake_http"
			blob = {"--blob="..fake..":@"..param.v.FAKE_HTTP}
		else
			fake = "fake_default_http"
			blob = {}
		end
	else
		if param.v.FAKE_HTTPS then
			fake = "fake_tls"
			blob = {"--blob="..fake..":@"..param.v.FAKE_HTTPS}
		else
			fake = "fake_default_tls"
			blob = {}
		end
	end

	local function vary_(pre, fool, post)
		local host=param.v.HOSTFAKE and "host="..param.v.HOSTFAKE..":" or ""
		local base=string.format("--lua-desync=hostfakesplit:%s%s:repeats=%s",host,fool,param.v.FAKE_REPEATS)
		local fakos=string.format("--lua-desync=fake:blob=%s:%s:repeats=%u",fake,fool,param.v.FAKE_REPEATS)
		local ok=false
		for j,strato in ipairs(HOSTFAKE_MOD) do
			ok = strategy_curl_single_tester(target, working, array_append(blob,pre,PAYLOAD_FILTER[param.proto],fakos,base..strato,post)) or ok
			if ok and target.scanlevel=="veryquick" then break end
		end
		return ok
	end
	local function vary(pre, fool, post)
		local post_fixed = post or {}
		local ok=false
		ok = vary_(pre, fool, post_fixed) or ok
		if ok and target.scanlevel=="veryquick" then return ok end
		if string.find(fool,"tcp_md5",1,true) then
			ok = vary_(pre, fool,array_append(post_fixed,"--payload=empty","--out-range=<s1","--lua-desync=send:"..param.v.TCP_MD5))
			 or ok
		end
		return ok
	end

	for n, wss in ipairs({{},WSSIZE_MOD}) do
		local ok_any

		local ok=false
		for ttl=param.v.MIN_TTL,param.v.MAX_TTL do
			for j,f in ipairs(curl_standard_ack1_drop(target)) do
				ok = vary(wss,TTL_MOD[target.l3proto]..ttl,f) or ok
				if ok and target.scanlevel~="force" then break end
			end
			if ok then break end
		end
		ok_any = ok

		ok = false
		for i,fooling in ipairs(param.v.foolings_tcp[target.l3proto]) do
			ok = vary(wss,fooling) or ok
			if target.scanlevel=="veryquick" and ok then break end
		end
		ok_any = ok_any or ok

		ok = false
		for delta=param.v.MIN_AUTOTTL_DELTA,param.v.MAX_AUTOTTL_DELTA do
			for j,f in ipairs(curl_standard_ack1_drop(target)) do
				ok = vary(wss,string.format("%s%u,%s",AUTOTTL_MOD[target.l3proto],delta,param.v.AUTOTTL_RANGE),f) or ok
				if ok and target.scanlevel~="force" then break end
			end
			if target.scanlevel=="veryquick" and ok then break end
		end
		ok_any = ok_any or ok

		if ok_any and target.scanlevel~="force" and #wss==0 then
			-- do not need more complex tests with hostfake
			param.skip["hostfake"]=true
		end
		if param.proto~="https_12" or param.v.NOTEST.WSSIZE or ok_any and target.scanlevel~="force" then
			-- wssize is useful only for tls 1.2
			break
		end
	end
end
local function curl_standard_quic(target, working, param)
	if param.proto~="http3" or param.v.NOTEST.QUIC then
		return
	end
	print_script_name()

	local fake, blob
	if param.v.FAKE_QUIC then
		fake = "fake_quic"
		blob = {"--blob="..fake..":@"..param.v.FAKE_QUIC}
	else
		fake = "fake_default_quic"
		blob = {}
	end

	local ok=false
	for i,rep in ipairs{1,2,5,10,20} do
		ok = strategy_curl_single_tester(target, working, array_append(blob,PAYLOAD_FILTER[param.proto],
		  string.format("--lua-desync=fake:blob=%s:repeats=%u",fake,rep)
		  )) or ok
		if ok and target.scanlevel~="force" then break end
	end

	ok = false
	for i,pos in ipairs{8,16,32,64} do
		ok = strategy_curl_single_tester(target, working, array_append(PAYLOAD_FILTER[param.proto],
		  string.format("--lua-desync=send:ipfrag:ipfrag_pos_udp=%u",pos)
		  )) or ok
		if ok and target.scanlevel~="force" then break end
	end

	ok = false
	for i,pos in ipairs{8,16,32,64} do
		ok = strategy_curl_single_tester(target, working, array_append(blob,PAYLOAD_FILTER[param.proto],
		  string.format("--lua-desync=fake:blob=%s:repeats=%u",fake,param.v.FAKE_REPEATS),
		  string.format("--lua-desync=send:ipfrag:ipfrag_pos_udp=%u",pos)
		  )) or ok
		if ok and target.scanlevel~="force" then break end
	end
end

function strategy_curl_standard_tester(...)
	curl_standard_basic_http(...)
	curl_standard_misc(...)
	curl_standard_oob(...)
	curl_standard_multi(...)
	curl_standard_syndata(...)
	curl_standard_fake(...)
	curl_standard_faked(...)
	curl_standard_hostfake(...)
	curl_standard_fake_multi(...)
	curl_standard_fake_faked(...)
	curl_standard_fake_hostfake(...)
	curl_standard_quic(...)
end

local function blockcheck_standard_notest(v, tests)
	-- TESTS=BASIC_HTTP,HOSTFAKE_HTTP,FAKED_HTTPS - inclusion, disable others
	-- NOTESTS=BASIC_HTTP,HOSTFAKE_HTTP,FAKED_HTTPS - exclusion
	-- NOTEST_FAKED_HTTP=1 NOTEST_OOB_HTTPS=1 - exclusion, blockcheck2 compatible
	v.NOTEST={}
	local s = os.getenv("TESTS")
	local t
	if tests then
		t = tests
	elseif s then
		t = tokenize(string.lower(s),"[^,%s]+")
	end
	if t then
		for i,var in ipairs(STD_ALL_TESTS) do
			if not array_search(t,var) then v.NOTEST[string.upper(var)] = true end
		end
	end
	s = os.getenv("NOTESTS")
	if s then
		s = string.lower(s)
		local t = tokenize(s,"[^,%s]+")
		for i,var in ipairs(t) do
			if array_search(STD_ALL_TESTS,var) then v.NOTEST[string.upper(var)] = true end
		end
	end
	-- blockcheck2 compatible NOTEST_*
	for i,var in ipairs(STD_ALL_TESTS) do
		if os.getenv("NOTEST_"..string.upper(var))=="1" then v.NOTEST[string.upper(var)] = true end
	end
end

-- standard test blockcheck compatible vars
function blockcheck_standard_vars()
	local v=blockcheck_vars() -- base vars

	blockcheck_standard_notest(v)

	v.MIN_TTL=tonumber(os.getenv("MIN_TTL")) or 1
	v.MAX_TTL=tonumber(os.getenv("MAX_TTL")) or 12
	v.MIN_AUTOTTL_DELTA=tonumber(os.getenv("MAX_AUTOTTL_DELTA")) or 1
	v.MAX_AUTOTTL_DELTA=tonumber(os.getenv("MAX_AUTOTTL_DELTA")) or 5
	v.AUTOTTL_RANGE=os.getenv("AUTOTTL_RANGE") or "3-20"
	v.MULTIDISORDER=os.getenv("MULTIDISORDER") or "multidisorder"

	local fool6="ip6_hopbyhop ip6_hopbyhop:ip6_hopbyhop2 ip6_destopt ip6_routing ip6_ah"
	v.FAKE_REPEATS=tonumber(os.getenv("FAKE_REPEATS")) or 1
	local foolings_tcp=tokenize(os.getenv("FOOLINGS_TCP") or "tcp_md5 badsum tcp_seq=-3000 tcp_seq=1000000 tcp_ack=-66000:tcp_ts_up tcp_ts=-1000 tcp_flags_unset=ACK tcp_flags_set=SYN","[^,%s]+")
	local foolings6_tcp=tokenize(os.getenv("FOOLINGS6_TCP") or fool6,"[^,%s]+")
	v.foolings_tcp={[4] = foolings_tcp, [6] = array_append(foolings_tcp,foolings6_tcp)}
	local foolings_udp=tokenize(os.getenv("FOOLINGS_UDP") or "badsum","[^,%s]+")
	local foolings6_udp=tokenize(os.getenv("FOOLINGS6_UDP") or fool6,"[^,%s]+")
	v.foolings_udp={[4] = foolings_udp, [6] = array_append(foolings_udp,foolings6_udp)}

	-- OpenBSD can occupy 24 bytes in tcp options in SYN packet leaving no space for the md5 header. tcp_nop_del reqd
	-- we dont support OpenBSD now in luacheck but copy blockcheck behavior
	v.TCP_MD5=os.getenv("TCP_MD5") or "tcp_md5"

	-- blob files
	v.SEQOVL_PATTERN_HTTP = os.getenv("SEQOVL_PATTERN_HTTP")
	v.SEQOVL_PATTERN_HTTPS = os.getenv("SEQOVL_PATTERN_HTTPS")
	v.FAKE_HTTP = os.getenv("FAKE_HTTP")
	v.FAKE_HTTPS = os.getenv("FAKE_HTTPS")
	v.FAKE_QUIC = os.getenv("FAKE_QUIC")
	v.FAKED_PATTERN_HTTP = os.getenv("FAKED_PATTERN_HTTP")
	v.FAKED_PATTERN_HTTPS = os.getenv("FAKED_PATTERN_HTTPS")

	-- hostname
	v.HOSTFAKE = os.getenv("HOSTFAKE")

	return v
end

function luacheck_blockcheck_standard(vars)
	-- check engine requires full URLs, not blockcheck-compatible domain or domain/uri
	local target_http_urls, target_https_urls = blockcheck_urls(vars.DOMAINS)

	-- standard vars are standard test specific
	local targets = {}
	if vars.ENABLE_HTTP then
		table.insert(targets, make_blockcheck_target(vars, target_http_urls, "tcp", nil, {proto="http", v=vars}))
	end
	if vars.ENABLE_HTTPS_TLS12 then
		table.insert(targets, make_blockcheck_target(
		  vars, target_https_urls, "tcp", array_append(TLS12_MOD, https_get_mod(vars)), {proto="https_12", v=vars}))
	end
	if vars.ENABLE_HTTPS_TLS13 then
		table.insert(targets, make_blockcheck_target(
		  vars, target_https_urls, "tcp", array_append(TLS13_MOD, https_get_mod(vars)), {proto="https_13", v=vars}))
	end
	if vars.ENABLE_HTTP3 then
		table.insert(targets, make_blockcheck_target(
		  vars, target_https_urls, "udp", array_append(HTTP3_MOD, https_get_mod(vars)), {proto="http3", v=vars}))
	end

	test_and_report_curl_targets(targets, strategy_curl_standard_tester)
end

function luacheck_standard()
	luacheck_blockcheck_standard(blockcheck_standard_vars())
end



-- INTERACTIVE PART

local noise = require "linenoise"

local function final_pause()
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
		error(CHECKER_ANSI.RED.."CANCELLED"..CHECKER_ANSI.RESET)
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
-- ask standard blockcheck vars
function blockcheck_vars_interactive(bvars)
	local input

	print("specify domain(s) to test. multiple domains are space separated. URIs are supported (rutracker.org/forum/index.php)")
	input = linenoise(string.format("domain(s) (default: %s) : ",table.concat(bvars.DOMAINS,' ')))
	if input~="" then bvars.DOMAINS = tokenize(input) end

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

	print()
	print("select tests")
	local tests={"all"}
	for i,test in ipairs(STD_ALL_TESTS) do
		if not bvars.NOTEST[string.upper(test)] then
			table.insert(tests,test)
		end
	end
	local tests_selected = ask_list_multi(tests,"all")
	blockcheck_standard_notest(bvars,not array_search(tests_selected,"all") and tests_selected or nil)

	return bvars
end

function luacheck_example_interactive()
	print()
	luacheck_blockcheck_list(stratos_example(), blockcheck_vars_interactive(blockcheck_vars()))
	final_pause()
end

function luacheck_standard_interactive()
	print()
	luacheck_blockcheck_standard(blockcheck_vars_interactive(blockcheck_standard_vars()))
	final_pause()
end


-- SYSINFO

local function print_sysinfo()
	-- global once
	if LUA_CHECKER_SYSINFO_PRINTED then return end

	print()
	print("luacheck")
	print("uname: "..UNAME_ALL.sysname)
	print("release: "..UNAME_ALL.release)
	print("ver: "..UNAME_ALL.version)
	print("arch: "..UNAME_ALL.machine)
	io.flush()
	if posix_sys_stat.stat("/etc/os-release") then
		process_execute_wait("grep",{"-e","^NAME=","-e","^VERSION=","/etc/os-release"},nil,PROCESS_STD_CLOSE)
	end
	process_execute_wait(CHECKER.CURL,{"--version"})
	if UNAME=="CYGWIN" then
		process_execute_wait("cmd",{"/c","ver"})
	end

	LUA_CHECKER_SYSINFO_PRINTED=true
end

if not os.getenv("NO_SYSINFO") then print_sysinfo() end
