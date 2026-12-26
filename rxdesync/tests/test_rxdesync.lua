-- Automated unit test suite for rxdesync.lua
-- Runs both inside winws2 (--lua-init=@lua/rxdesync.lua --lua-init=@tests/test_rxdesync.lua)
-- and standalone under Lua 5.4 / LuaJIT.

local mod = nil
if type(rxdesync) == "function" then
    -- Loaded via winws2 --lua-init: require or call global rxdesync directly
    local ok, loaded = pcall(require, "lua.rxdesync")
    if ok and type(loaded) == "table" then mod = loaded end
else
    package.path = "./lua/?.lua;../lua/?.lua;" .. package.path
    mod = require("rxdesync")
end

local C_TH_FIN         = TH_FIN         or 0x01
local C_TH_SYN         = TH_SYN         or 0x02
local C_TH_RST         = TH_RST         or 0x04
local C_TH_ACK         = TH_ACK         or 0x10
local C_TCP_KIND_SCALE = TCP_KIND_SCALE or 3
local C_VERDICT_PASS   = VERDICT_PASS   or 0
local C_VERDICT_MODIFY = VERDICT_MODIFY or 1

local passed = 0
local function check(cond, msg)
    if not cond then
        error("TEST FAILED: " .. tostring(msg), 2)
    end
    passed = passed + 1
end

local function make_desync(opts)
    return {
        outgoing = opts.outgoing and true or false,
        l7payload = opts.l7payload or "empty",
        arg = opts.arg or { quiet = "1" },
        dis = {
            tcp = {
                th_flags = opts.flags or 0,
                th_seq = opts.seq or 0,
                th_ack = opts.ack or 0,
                th_win = opts.win or 1024,
                options = opts.options or {},
            },
            payload = opts.payload or "",
        },
        track = opts.track or { lua_state = {}, pos = { dt = opts.dt or 0 } },
    }
end

-- Synthetic TLS records (RFC 8446 / RFC 5246)
local TLS_CH = string.char(0x16, 0x03, 0x01, 0x00, 0x20, 0x01) .. string.rep("A", 31)
local TLS_SH = string.char(0x16, 0x03, 0x03, 0x00, 0x20, 0x02) .. string.rep("B", 31)
local TLS_APP = string.char(0x17, 0x03, 0x03, 0x00, 0x40) .. string.rep("C", 64)

-- Test 1: Full TCP + TLS 1.3 lifecycle (SYN -> SYN-ACK -> ACK -> CH -> SH -> APP -> FIN/FIN-ACK)
do
    local track = { lua_state = {}, pos = { dt = 0.001 } }
    local scale_opt_out = { { kind = C_TCP_KIND_SCALE, data = string.char(8) } }
    local scale_opt_in  = { { kind = C_TCP_KIND_SCALE, data = string.char(7) } }

    -- SYN
    local d1 = make_desync({ outgoing = true, flags = C_TH_SYN, seq = 1000, win = 64240, options = scale_opt_out, track = track })
    check(rxdesync(nil, d1) == C_VERDICT_PASS, "SYN verdict PASS")
    check(track.lua_state.rxdesync.phase == "SYN_SENT", "phase SYN_SENT")
    check(track.lua_state.rxdesync.out.window_scale == 8, "out window_scale == 8")
    -- Verify Window Scale option NOT mutated
    check(string.byte(d1.dis.tcp.options[1].data, 1) == 8, "SYN scale preserved")

    -- SYN-ACK
    local d2 = make_desync({ outgoing = false, flags = C_TH_SYN + C_TH_ACK, seq = 5000, ack = 1001, win = 65160, options = scale_opt_in, track = track })
    check(rxdesync(nil, d2) == C_VERDICT_PASS, "SYN-ACK verdict PASS")
    check(track.lua_state.rxdesync.phase == "SYN_RECV", "phase SYN_RECV")
    check(track.lua_state.rxdesync["in"].window_scale == 7, "in window_scale == 7")

    -- ACK (ESTABLISHED)
    local d3 = make_desync({ outgoing = true, flags = C_TH_ACK, seq = 1001, ack = 5001, win = 256, track = track })
    check(rxdesync(nil, d3) == C_VERDICT_PASS, "ACK verdict PASS")
    check(track.lua_state.rxdesync.phase == "ESTABLISHED", "phase ESTABLISHED")

    -- ClientHello
    local d4 = make_desync({ outgoing = true, flags = C_TH_ACK, seq = 1001, ack = 5001, payload = TLS_CH, l7payload = "tls_client_hello", track = track })
    check(rxdesync(nil, d4) == C_VERDICT_PASS, "CH verdict PASS")
    check(track.lua_state.rxdesync.phase == "TLS_CLIENT_HELLO", "phase TLS_CLIENT_HELLO")
    check(track.lua_state.rxdesync.tls_client_hello == true, "tls_client_hello flag")

    -- ServerHello
    local d5 = make_desync({ outgoing = false, flags = C_TH_ACK, seq = 5001, ack = 1001 + #TLS_CH, payload = TLS_SH, l7payload = "tls_server_hello", track = track })
    check(rxdesync(nil, d5) == C_VERDICT_PASS, "SH verdict PASS")
    check(track.lua_state.rxdesync.phase == "TLS_SERVER_HELLO", "phase TLS_SERVER_HELLO")
    check(track.lua_state.rxdesync.tls_server_hello == true, "tls_server_hello flag")

    -- Application Data
    local d6 = make_desync({ outgoing = false, flags = C_TH_ACK, seq = 5001 + #TLS_SH, ack = 1001 + #TLS_CH, payload = TLS_APP, track = track })
    check(rxdesync(nil, d6) == C_VERDICT_PASS, "APP verdict PASS")
    check(track.lua_state.rxdesync.phase == "DATA_TRANSFER", "phase DATA_TRANSFER")

    -- Retransmit detection
    local d6_ret = make_desync({ outgoing = false, flags = C_TH_ACK, seq = 5001 + #TLS_SH, ack = 1001 + #TLS_CH, payload = TLS_APP, track = track })
    check(rxdesync(nil, d6_ret) == C_VERDICT_PASS, "Retransmit verdict PASS")
    check(track.lua_state.rxdesync["in"].retransmits == 1, "retransmits == 1")

    -- Duplicate ACK detection (3 identical pure ACKs -> dup_ack_run >= 2)
    for _ = 1, 3 do
        rxdesync(nil, make_desync({ outgoing = true, flags = C_TH_ACK, seq = 1001 + #TLS_CH, ack = 5001 + #TLS_SH, track = track }))
    end
    check(track.lua_state.rxdesync.out.dup_acks >= 1, "dup_acks detected")

    -- Weak reference check for GC cleanup after FIN/FIN-ACK
    local weak = setmetatable({ ref = track.lua_state.rxdesync }, { __mode = "v" })

    -- Client FIN
    rxdesync(nil, make_desync({ outgoing = true, flags = C_TH_FIN + C_TH_ACK, seq = 1001 + #TLS_CH, ack = 5001 + #TLS_SH + #TLS_APP, track = track }))
    check(track.lua_state.rxdesync.phase == "CLOSING", "phase CLOSING")

    -- Server FIN + ACK of client FIN
    rxdesync(nil, make_desync({ outgoing = false, flags = C_TH_FIN + C_TH_ACK, seq = 5001 + #TLS_SH + #TLS_APP, ack = 1001 + #TLS_CH + 1, track = track }))
    -- Client ACK of server FIN
    rxdesync(nil, make_desync({ outgoing = true, flags = C_TH_ACK, seq = 1001 + #TLS_CH + 1, ack = 5001 + #TLS_SH + #TLS_APP + 1, track = track }))
    check(track.lua_state.rxdesync == false, "state tombstoned after FIN-ACK")

    collectgarbage("collect")
    collectgarbage("collect")
    check(weak.ref == nil, "state table garbage-collected after FIN-ACK")
end

-- Test 2: 32-bit Sequence Number Wraparound & Disjoint ISNs (client ISN >> server ISN)
do
    local track = { lua_state = {}, pos = { dt = 0 } }
    local wrap_seq = 4294967295 -- 2^32 - 1
    rxdesync(nil, make_desync({ outgoing = true, flags = C_TH_SYN, seq = wrap_seq, track = track }))
    rxdesync(nil, make_desync({ outgoing = false, flags = C_TH_SYN + C_TH_ACK, seq = 10, ack = 0, track = track }))
    rxdesync(nil, make_desync({ outgoing = true, flags = C_TH_ACK, seq = 0, ack = 11, track = track }))
    check(track.lua_state.rxdesync.phase == "ESTABLISHED", "32-bit SEQ wraparound ESTABLISHED")

    -- Regression test: client ISN > server ISN (server ISN behind client ISN in 32-bit space)
    local track2 = { lua_state = {}, pos = { dt = 0 } }
    rxdesync(nil, make_desync({ outgoing = true, flags = C_TH_SYN, seq = 2000000000, track = track2 }))
    rxdesync(nil, make_desync({ outgoing = false, flags = C_TH_SYN + C_TH_ACK, seq = 100, ack = 2000000001, track = track2 }))
    rxdesync(nil, make_desync({ outgoing = true, flags = C_TH_ACK, seq = 2000000001, ack = 101, track = track2 }))
    check(track2.lua_state.rxdesync.phase == "ESTABLISHED", "disjoint ISN ESTABLISHED")
end

-- Test 3: RST immediate cleanup
do
    local track = { lua_state = {}, pos = { dt = 0 } }
    rxdesync(nil, make_desync({ outgoing = true, flags = C_TH_SYN, seq = 100, track = track }))
    local weak = setmetatable({ ref = track.lua_state.rxdesync }, { __mode = "v" })
    rxdesync(nil, make_desync({ outgoing = false, flags = C_TH_RST, seq = 0, track = track }))
    check(track.lua_state.rxdesync == false, "RST tombstones state")
    collectgarbage("collect")
    collectgarbage("collect")
    check(weak.ref == nil, "RST state garbage-collected")
end

-- Test 4: Logical idle timeout cleanup
do
    local track = { lua_state = {}, pos = { dt = 1.0 } }
    local arg = { quiet = "1", idle_timeout = "5" }
    rxdesync(nil, make_desync({ outgoing = true, flags = C_TH_SYN, seq = 100, arg = arg, track = track }))
    track.pos.dt = 10.0
    rxdesync(nil, make_desync({ outgoing = true, flags = C_TH_ACK, seq = 101, arg = arg, track = track }))
    check(track.lua_state.rxdesync == false, "idle_timeout cleans state")
end

-- Test 5: Experimental window_guard mode preserves Window Scale and only clamps pre-ServerHello th_win
do
    local track = { lua_state = {}, pos = { dt = 0 } }
    local arg = { quiet = "1", mode = "window_guard", guard_win = "1", guard_pkts = "2" }
    local scale_opt = { { kind = C_TCP_KIND_SCALE, data = string.char(8) } }

    -- SYN must NOT be modified, scale must remain 8
    local d_syn = make_desync({ outgoing = true, flags = C_TH_SYN, seq = 10, win = 64240, options = scale_opt, arg = arg, track = track })
    check(rxdesync(nil, d_syn) == C_VERDICT_PASS, "window_guard does not modify SYN")
    check(string.byte(d_syn.dis.tcp.options[1].data, 1) == 8, "window_guard preserves scale=8")
    check(d_syn.dis.tcp.th_win == 64240, "window_guard preserves SYN win")

    -- SYN-ACK
    rxdesync(nil, make_desync({ outgoing = false, flags = C_TH_SYN + C_TH_ACK, seq = 50, ack = 11, arg = arg, track = track }))

    -- Handshake ACK (pre-ServerHello): th_win clamped to 1
    local d_ack = make_desync({ outgoing = true, flags = C_TH_ACK, seq = 11, ack = 51, win = 512, arg = arg, track = track })
    check(rxdesync(nil, d_ack) == C_VERDICT_MODIFY, "window_guard modifies pre-SH ACK")
    check(d_ack.dis.tcp.th_win == 1, "window_guard clamped th_win to 1")

    -- ServerHello arrives -> guard automatically disengages
    rxdesync(nil, make_desync({ outgoing = false, flags = C_TH_ACK, seq = 51, ack = 11, payload = TLS_SH, l7payload = "tls_server_hello", arg = arg, track = track }))

    -- Subsequent outgoing ACK must pass unmodified with natural OS window
    local d_post = make_desync({ outgoing = true, flags = C_TH_ACK, seq = 11, ack = 51 + #TLS_SH, win = 1024, arg = arg, track = track })
    check(rxdesync(nil, d_post) == C_VERDICT_PASS, "window_guard stops after ServerHello")
    check(d_post.dis.tcp.th_win == 1024, "post-SH OS window untouched")
end

-- Test 6: Handshake cutoff triggers instance_cutoff(ctx)
do
    local cutoff_called = 0
    local orig_cutoff = instance_cutoff
    instance_cutoff = function() cutoff_called = cutoff_called + 1 end

    local track = { lua_state = {}, pos = { dt = 0 } }
    local arg = { quiet = "1", cutoff = "handshake" }
    local fake_ctx = {}

    rxdesync(fake_ctx, make_desync({ outgoing = true, flags = C_TH_SYN, seq = 1, arg = arg, track = track }))
    rxdesync(fake_ctx, make_desync({ outgoing = false, flags = C_TH_SYN + C_TH_ACK, seq = 10, ack = 2, arg = arg, track = track }))
    rxdesync(fake_ctx, make_desync({ outgoing = true, flags = C_TH_ACK, seq = 2, ack = 11, arg = arg, track = track }))
    rxdesync(fake_ctx, make_desync({ outgoing = true, flags = C_TH_ACK, seq = 2, ack = 11, payload = TLS_CH, l7payload = "tls_client_hello", arg = arg, track = track }))
    rxdesync(fake_ctx, make_desync({ outgoing = false, flags = C_TH_ACK, seq = 11, ack = 2 + #TLS_CH, payload = TLS_SH, l7payload = "tls_server_hello", arg = arg, track = track }))
    check(cutoff_called == 0, "cutoff not called before DATA_TRANSFER")
    rxdesync(fake_ctx, make_desync({ outgoing = false, flags = C_TH_ACK, seq = 11 + #TLS_SH, ack = 2 + #TLS_CH, payload = TLS_APP, arg = arg, track = track }))
    check(cutoff_called == 1, "cutoff called once upon DATA_TRANSFER")

    instance_cutoff = orig_cutoff
end

-- Test 7: Bounded memory stress test (warmup for LuaJIT traces + 5,000 sequential flows + ring buffer cap)
do
    local function run_batch(n_flows)
        for f = 1, n_flows do
            local track = { lua_state = {}, pos = { dt = 0 } }
            rxdesync(nil, make_desync({ outgoing = true, flags = C_TH_SYN, seq = f, track = track }))
            for s = 1, 80 do
                rxdesync(nil, make_desync({ outgoing = false, flags = C_TH_ACK, seq = s * 100, payload = "0123456789", track = track }))
            end
            -- Verify ring buffer never exceeds 32 entries
            local count = 0
            for _ in pairs(track.lua_state.rxdesync["in"].history.lengths) do count = count + 1 end
            check(count <= 32, "ring buffer bounded at 32 slots")
            rxdesync(nil, make_desync({ outgoing = false, flags = C_TH_RST, seq = 0, track = track }))
        end
    end
    -- Warmup so LuaJIT finishes trace compilation before measuring steady-state heap
    run_batch(200)
    collectgarbage("collect")
    collectgarbage("collect")
    local mem_before = collectgarbage("count")
    run_batch(5000)
    collectgarbage("collect")
    collectgarbage("collect")
    local mem_after = collectgarbage("count")
    local delta_kb = mem_after - mem_before
    check(delta_kb < 32, "no unbounded memory growth (delta_kb=" .. tostring(delta_kb) .. ")")
end

-- Test 8: RFC 7323 §2.2 + RFC 9293 §3.8.6.1 zwp_split prototype (unscaled SYN win=2, preserved scale=8, ZWP release & cutoff)
do
    local cutoff_called = 0
    local orig_cutoff = instance_cutoff
    instance_cutoff = function() cutoff_called = cutoff_called + 1 end

    local track = { lua_state = {}, pos = { dt = 0.0 } }
    local arg = { quiet = "1", mode = "zwp_split", guard_win = "2", guard_pkts = "2", cutoff = "handshake" }
    local scale_opt = { { kind = C_TCP_KIND_SCALE, data = string.char(8) } }

    -- SYN: unscaled th_win=2, scale=8 MUST be preserved
    local d_syn = make_desync({ outgoing = true, flags = C_TH_SYN, seq = 10, win = 65535, options = scale_opt, arg = arg, track = track })
    check(rxdesync({}, d_syn) == C_VERDICT_MODIFY, "zwp_split modifies SYN th_win")
    check(d_syn.dis.tcp.th_win == 2, "zwp_split SYN th_win == 2")
    check(string.byte(d_syn.dis.tcp.options[1].data, 1) == 8, "zwp_split preserves scale=8")

    -- SYN-ACK
    rxdesync({}, make_desync({ outgoing = false, flags = C_TH_SYN + C_TH_ACK, seq = 50, ack = 11, options = scale_opt, arg = arg, track = track }))

    -- 3rd-way ACK -> th_win=0
    local d_ack = make_desync({ outgoing = true, flags = C_TH_ACK, seq = 11, ack = 51, win = 8441, arg = arg, track = track })
    check(rxdesync({}, d_ack) == C_VERDICT_MODIFY, "zwp_split zeroes 3rd-way ACK win")
    check(d_ack.dis.tcp.th_win == 0, "zwp_split 3rd-way ACK th_win == 0")

    -- ClientHello -> th_win=0
    local d_ch = make_desync({ outgoing = true, flags = C_TH_ACK, seq = 11, ack = 51, win = 8441, payload = TLS_CH, l7payload = "tls_client_hello", arg = arg, track = track })
    check(rxdesync({}, d_ch) == C_VERDICT_MODIFY, "zwp_split zeroes ClientHello win")
    check(d_ch.dis.tcp.th_win == 0, "zwp_split ClientHello th_win == 0")

    -- Server sends 1-byte ZWP (0x16) -> releases zwp_split
    track.pos.dt = 0.25
    rxdesync({}, make_desync({ outgoing = false, flags = C_TH_ACK, seq = 51, ack = 11 + #TLS_CH, payload = string.char(0x16), arg = arg, track = track }))
    check(track.lua_state.rxdesync.zwp_released == true, "zwp_split released on 1-byte ZWP")

    -- Next outgoing ACK + ChangeCipherSpec passes unmodified with natural OS window and triggers cutoff
    local ccs = string.char(0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
    local d_ccs = make_desync({ outgoing = true, flags = C_TH_ACK, seq = 11 + #TLS_CH, ack = 52, win = 8441, payload = ccs, arg = arg, track = track })
    check(rxdesync({}, d_ccs) == C_VERDICT_PASS, "zwp_split passes post-ZWP packet unmodified")
    check(d_ccs.dis.tcp.th_win == 8441, "natural OS th_win restored after ZWP")
    check(cutoff_called == 1, "zwp_split triggers instance_cutoff after handshake")

    -- Timeout fallback check (no 1-byte probe arrives, zwp_wait_ms expires)
    local track2 = { lua_state = {}, pos = { dt = 0.0 } }
    local arg2 = { quiet = "1", mode = "zwp_split", zwp_wait_ms = "200" }
    rxdesync(nil, make_desync({ outgoing = true, flags = C_TH_SYN, seq = 1, win = 65535, options = scale_opt, arg = arg2, track = track2 }))
    rxdesync(nil, make_desync({ outgoing = false, flags = C_TH_SYN + C_TH_ACK, seq = 10, ack = 2, arg = arg2, track = track2 }))
    rxdesync(nil, make_desync({ outgoing = true, flags = C_TH_ACK, seq = 2, ack = 11, win = 512, arg = arg2, track = track2 }))
    track2.pos.dt = 0.3
    local d_late = make_desync({ outgoing = true, flags = C_TH_ACK, seq = 2, ack = 11, win = 512, arg = arg2, track = track2 })
    check(rxdesync(nil, d_late) == C_VERDICT_PASS, "zwp_split releases on zwp_wait_ms timeout")
    check(d_late.dis.tcp.th_win == 512, "window untouched after zwp_wait_ms timeout")

    -- Test 9: Fragmented TLS ServerHello (1-byte 0x16 ZWP + remainder 03 03 00 20 02 ...) detected by 6-byte reassembler
    local track3 = { lua_state = {}, pos = { dt = 0.0 } }
    local arg3 = { quiet = "1", mode = "zwp_split", guard_win = "2", guard_pkts = "3" }
    rxdesync(nil, make_desync({ outgoing = true, flags = C_TH_SYN, seq = 100, win = 65535, options = scale_opt, arg = arg3, track = track3 }))
    rxdesync(nil, make_desync({ outgoing = false, flags = C_TH_SYN + C_TH_ACK, seq = 500, ack = 101, options = scale_opt, arg = arg3, track = track3 }))
    rxdesync(nil, make_desync({ outgoing = true, flags = C_TH_ACK, seq = 101, ack = 501, win = 1024, payload = TLS_CH, l7payload = "tls_client_hello", arg = arg3, track = track3 }))
    -- Segment 1: 1-byte ZWP (0x16)
    rxdesync(nil, make_desync({ outgoing = false, flags = C_TH_ACK, seq = 501, ack = 101 + #TLS_CH, payload = string.sub(TLS_SH, 1, 1), arg = arg3, track = track3 }))
    check(track3.lua_state.rxdesync.tls_server_hello == false, "1-byte 0x16 alone is not yet full ServerHello")
    -- Segment 2: remainder (03 03 00 20 02 ...)
    rxdesync(nil, make_desync({ outgoing = false, flags = C_TH_ACK, seq = 502, ack = 101 + #TLS_CH, payload = string.sub(TLS_SH, 2), arg = arg3, track = track3 }))
    check(track3.lua_state.rxdesync.tls_server_hello == true, "fragmented ServerHello (1B + rest) detected by 6-byte reassembler")
    check(track3.lua_state.rxdesync["in"].tls_hdr_buf == nil, "6-byte prefix buffer freed immediately after detection")

    -- Test 10: RFC 9293 safety — retransmit during zwp_split immediately releases zero-window
    local track4 = { lua_state = {}, pos = { dt = 0.0 } }
    local arg4 = { quiet = "1", mode = "zwp_split", guard_win = "2", guard_pkts = "4" }
    rxdesync(nil, make_desync({ outgoing = true, flags = C_TH_SYN, seq = 100, win = 65535, options = scale_opt, arg = arg4, track = track4 }))
    rxdesync(nil, make_desync({ outgoing = false, flags = C_TH_SYN + C_TH_ACK, seq = 500, ack = 101, options = scale_opt, arg = arg4, track = track4 }))
    rxdesync(nil, make_desync({ outgoing = true, flags = C_TH_ACK, seq = 101, ack = 501, win = 1024, payload = TLS_CH, l7payload = "tls_client_hello", arg = arg4, track = track4 }))
    -- Retransmit of ClientHello
    local d_ret = make_desync({ outgoing = true, flags = C_TH_ACK, seq = 101, ack = 501, win = 1024, payload = TLS_CH, l7payload = "tls_client_hello", arg = arg4, track = track4 })
    check(rxdesync(nil, d_ret) == C_VERDICT_PASS, "zwp_split releases immediately on retransmit")
    check(d_ret.dis.tcp.th_win == 1024, "retransmit packet keeps natural OS window")

    instance_cutoff = orig_cutoff
end

print(string.format("PASS: test_rxdesync.lua (%d assertions passed)", passed))
if io and io.stdout then io.stdout:flush() end
