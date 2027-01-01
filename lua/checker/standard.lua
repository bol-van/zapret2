-- BLOCKCHECK STANDARD TEST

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
		print(CHECKER.ANSI.GREEN.."skipped fakedsplit because multisplit succeeded"..CHECKER.ANSI.RESET)
	end
	-- do not test fakeddisorder if multidisorder works
	if not param.skip[param.v.MULTIDISORDER] or target.scanlevel=="force" then
		table.insert(splitfs,"fakeddisorder")
	else
		print(CHECKER.ANSI.GREEN.."skipped fakeddisorder because multidisorder succeeded"..CHECKER.ANSI.RESET)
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
		print(CHECKER.ANSI.GREEN.."skipped tests with multisplit because multisplit alone succeeded"..CHECKER.ANSI.RESET)
	end
	-- do not test fakeddisorder if multidisorder works
	if not param.skip[param.v.MULTIDISORDER] or target.scanlevel=="force" then
		table.insert(splitfs,param.v.MULTIDISORDER)
	else
		print(CHECKER.ANSI.GREEN.."skipped tests with "..param.v.MULTIDISORDER.." because "..param.v.MULTIDISORDER.." alone succeeded"..CHECKER.ANSI.RESET)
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
		print(CHECKER.ANSI.GREEN.."skipped because hostfake succeeded alone"..CHECKER.ANSI.RESET)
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
		  string.format("--lua-desync=send:ipfrag:ipfrag_pos_udp=%u",pos),
		  "--lua-desync=drop"
		  )) or ok
		if ok and target.scanlevel~="force" then break end
	end

	ok = false
	for i,pos in ipairs{8,16,32,64} do
		ok = strategy_curl_single_tester(target, working, array_append(blob,PAYLOAD_FILTER[param.proto],
		  string.format("--lua-desync=fake:blob=%s:repeats=%u",fake,param.v.FAKE_REPEATS),
		  string.format("--lua-desync=send:ipfrag:ipfrag_pos_udp=%u",pos),
		  "--lua-desync=drop"
		  )) or ok
		if ok and target.scanlevel~="force" then break end
	end
end

local function strategy_curl_standard_tester(...)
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
local function blockcheck_standard_vars()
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

local function luacheck_blockcheck_standard(vars)
	-- check engine requires full URLs, not blockcheck-compatible domain or domain/uri
	local target_http_urls, target_https_urls = blockcheck_urls(vars.DOMAINS)

	-- standard vars are standard test specific
	local targets = {}
	if vars.ENABLE_HTTP then
		table.insert(targets, make_blockcheck_target(vars, target_http_urls, "tcp", nil, {proto="http", v=vars}))
	end
	if vars.ENABLE_HTTPS_TLS12 then
		table.insert(targets, make_blockcheck_target(
		  vars, target_https_urls, "tcp", array_append(CHECKER.TLS12_MOD, https_get_mod(vars)), {proto="https_12", v=vars}))
	end
	if vars.ENABLE_HTTPS_TLS13 then
		table.insert(targets, make_blockcheck_target(
		  vars, target_https_urls, "tcp", array_append(CHECKER.TLS13_MOD, https_get_mod(vars)), {proto="https_13", v=vars}))
	end
	if vars.ENABLE_HTTP3 then
		table.insert(targets, make_blockcheck_target(
		  vars, target_https_urls, "udp", array_append(CHECKER.HTTP3_MOD, https_get_mod(vars)), {proto="http3", v=vars}))
	end

	test_and_report_curl_targets(targets, strategy_curl_standard_tester)
end


-- ask standard test blockcheck vars
local function blockcheck_standard_vars_interactive()
	local bvars = table_append(blockcheck_standard_vars(), blockcheck_vars_interactive())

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


local function batch()
	luacheck_blockcheck_standard(blockcheck_standard_vars())
end
local function interactive()
	print()
	luacheck_blockcheck_standard(blockcheck_standard_vars_interactive())
	checker_final_pause()
end

return {batch = batch, interactive = interactive}
