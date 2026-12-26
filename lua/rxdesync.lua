-- RXDESYNC 0.1.0-alpha — Experimental TCP/TLS state-machine & window-preserving Lua strategy for Zapret2.
-- Compatible with Zapret2 (winws2 / nfqws2, lua_compat_ver 6, LuaJIT 2.1) and standalone Lua 5.4 tests.
--
-- Confirmed Zapret2 API used:
--   desync.outgoing, desync.dis.{tcp, payload, ip, ip6}, desync.l7payload,
--   desync.track.{lua_state, pos, hostname}, desync.arg,
--   TH_SYN, TH_ACK, TH_FIN, TH_RST, TCP_KIND_SCALE,
--   VERDICT_PASS, VERDICT_MODIFY, bitand, instance_cutoff, DLOG.

local M = {
    version = "0.2.0-alpha",
    name = "rxdesync",
}

-- Constants (use Zapret2 globals when available, fallback for standalone Lua unit tests)
local C_TH_FIN         = TH_FIN         or 0x01
local C_TH_SYN         = TH_SYN         or 0x02
local C_TH_RST         = TH_RST         or 0x04
local C_TH_ACK         = TH_ACK         or 0x10
local C_TCP_KIND_SCALE = TCP_KIND_SCALE or 3
local C_VERDICT_PASS   = VERDICT_PASS   or 0
local C_VERDICT_MODIFY = VERDICT_MODIFY or 1

-- Portable bitand: prefer Zapret2 global, then LuaJIT bit, then arithmetic fallback
local band = bitand
if not band then
    local ok, bitlib = pcall(require, "bit")
    if ok and bitlib and bitlib.band then
        band = bitlib.band
    else
        band = function(a, b)
            local res, p = 0, 1
            while a > 0 and b > 0 do
                local ra = a % 2
                local rb = b % 2
                if ra == 1 and rb == 1 then res = res + p end
                a = (a - ra) / 2
                b = (b - rb) / 2
                p = p * 2
            end
            return res
        end
    end
end

-- 32-bit TCP sequence number helpers (RFC 9293)
local SEQ_SPACE = 4294967296 -- 2^32
local SEQ_HALF  = 2147483648 -- 2^31

local function seq_add(seq, n)
    return (seq + n) % SEQ_SPACE
end

-- Signed difference (a - b) in [-2^31, 2^31 - 1]
local function seq_diff(a, b)
    local d = (a - b) % SEQ_SPACE
    if d >= SEQ_HALF then
        d = d - SEQ_SPACE
    end
    return d
end

local function seq_ge(a, b)
    return seq_diff(a, b) >= 0
end

local function seq_gt(a, b)
    return seq_diff(a, b) > 0
end

-- TLS record constants (RFC 8446 §5.1 / RFC 5246 §6.2)
local TLS_CONTENT_NAMES = {
    [20] = "change_cipher_spec",
    [21] = "alert",
    [22] = "handshake",
    [23] = "application_data",
}

local TLS_HANDSHAKE_NAMES = {
    [1]  = "client_hello",
    [2]  = "server_hello",
    [11] = "certificate",
    [14] = "server_hello_done",
    [16] = "client_key_exchange",
    [20] = "finished",
}

-- Parse first TLS record header from raw TCP payload without copying payload strings.
local function parse_tls_record(payload)
    if type(payload) ~= "string" then return nil end
    local plen = #payload
    if plen < 5 then return nil end
    local ctype, vmaj, vmin, hi, lo = string.byte(payload, 1, 5)
    local cname = TLS_CONTENT_NAMES[ctype]
    if not cname then return nil end
    if vmaj ~= 3 or vmin > 4 then return nil end
    local rlen = hi * 256 + lo
    if rlen == 0 or rlen > 18432 then return nil end -- RFC 8446 max record + overhead

    local hs_type = nil
    local hs_name = nil
    if ctype == 22 and plen >= 6 then
        hs_type = string.byte(payload, 6)
        hs_name = TLS_HANDSHAKE_NAMES[hs_type]
    end
    return {
        content_type = ctype,
        content_name = cname,
        version_major = vmaj,
        version_minor = vmin,
        record_len = rlen,
        handshake_type = hs_type,
        handshake_name = hs_name,
    }
end

-- Parse TCP Window Scale option (RFC 7323 §2). Returns integer 0..14, "invalid", or nil (absent).
local function parse_window_scale(options)
    if not options then return nil end
    for i = 1, #options do
        local opt = options[i]
        if opt and opt.kind == C_TCP_KIND_SCALE then
            if type(opt.data) ~= "string" or #opt.data ~= 1 then
                return "invalid"
            end
            local val = string.byte(opt.data, 1)
            if val > 14 then return 14 end -- RFC 7323 §2.3 caps shift count at 14
            return val
        end
    end
    return nil
end

-- Module-level flow ID counter and aggregate telemetry (bounded scalars only, zero per-flow leaks)
local next_flow_id = 0
local stats = {
    flows_created = 0,
    flows_active = 0,
    flows_closed_fin = 0,
    flows_closed_rst = 0,
    flows_closed_timeout = 0,
    flows_cutoff = 0,
    packets_seen = 0,
    packets_modified = 0,
    retransmits_detected = 0,
    ooo_detected = 0,
    dup_acks_detected = 0,
}

-- Logging helper
local function emit(state, direction, event, details)
    if state.quiet then return end
    local line = string.format(
        "rxdesync flow=%d state=%s dir=%s event=%s%s",
        state.id,
        state.phase,
        direction,
        event,
        details and (" " .. details) or ""
    )
    if state.syslog and type(DLOG) == "function" then
        DLOG(line .. "\n")
    else
        print(line)
        if io and io.stdout then io.stdout:flush() end
    end
end

-- Bounded ring buffer for per-direction TCP segment tracking (detects retransmits & out-of-order)
local function create_side()
    return {
        syn_end = nil,
        syn_acked = false,
        fin_end = nil,
        fin_acked = false,
        window_scale = nil, -- integer 0..14, "invalid", or nil
        last_win = 0,
        max_seq_end = nil,
        last_ack = nil,
        dup_ack_run = 0,
        pkts = 0,
        bytes = 0,
        retransmits = 0,
        ooo = 0,
        dup_acks = 0,
        tls_hdr_buf = nil, -- bounded 6-byte prefix reassembler for fragmented TLS headers
        tls_hdr_seq = nil,
        history = nil, -- lazily allocated only when data segments appear
    }
end

local function observe_segment(side, seq, length, max_slots)
    local history = side.history
    if not history then
        history = { keys = {}, lengths = {}, next_slot = 1, log_at = 1 }
        side.history = history
    end

    local is_retransmit = false
    local is_ooo = false
    local seg_end = seq_add(seq, length)

    local prev_len = history.lengths[seq]
    if prev_len ~= nil then
        is_retransmit = true
        side.retransmits = side.retransmits + 1
        stats.retransmits_detected = stats.retransmits_detected + 1
    else
        if side.max_seq_end and seq_gt(side.max_seq_end, seq) then
            -- Segment starts before highest seen sequence end -> retransmit or out-of-order
            is_ooo = true
            side.ooo = side.ooo + 1
            stats.ooo_detected = stats.ooo_detected + 1
        end
        local slot = history.next_slot
        local evicted = history.keys[slot]
        if evicted ~= nil then
            history.lengths[evicted] = nil
        end
        history.keys[slot] = seq
        history.lengths[seq] = length
        history.next_slot = (slot % max_slots) + 1
    end

    if not side.max_seq_end or seq_gt(seg_end, side.max_seq_end) then
        side.max_seq_end = seg_end
    end

    local should_log_retrans = false
    if is_retransmit and side.retransmits >= history.log_at then
        should_log_retrans = true
        history.log_at = history.log_at * 2
    end
    return is_retransmit, is_ooo, should_log_retrans
end

local function parse_bool_arg(arg, key)
    if not arg then return false end
    local v = arg[key]
    if v == nil then return false end
    if v == false or v == "0" or v == "no" or v == "false" then return false end
    return true
end

local function parse_num_arg(arg, key, default_val, min_val, max_val)
    if not arg or arg[key] == nil or arg[key] == "" then return default_val end
    local n = tonumber(arg[key])
    if not n then return default_val end
    if min_val and n < min_val then n = min_val end
    if max_val and n > max_val then n = max_val end
    return math.floor(n)
end

local function close_flow(track, state, direction, reason)
    if state.closed then return end
    state.closed = true
    if reason == "rst_observed" then
        state.phase = "RESET"
        stats.flows_closed_rst = stats.flows_closed_rst + 1
    elseif reason == "idle_timeout" then
        state.phase = "CLOSED"
        stats.flows_closed_timeout = stats.flows_closed_timeout + 1
    else
        state.phase = "CLOSED"
        stats.flows_closed_fin = stats.flows_closed_fin + 1
    end
    stats.flows_active = math.max(0, stats.flows_active - 1)
    emit(state, direction, "closed", string.format(
        "reason=%s out_pkts=%d in_pkts=%d out_bytes=%d in_bytes=%d out_retrans=%d in_retrans=%d scale_out=%s scale_in=%s",
        reason,
        state.out.pkts, state["in"].pkts,
        state.out.bytes, state["in"].bytes,
        state.out.retransmits, state["in"].retransmits,
        tostring(state.out.window_scale or "absent"),
        tostring(state["in"].window_scale or "absent")
    ))
    -- Release references to inner tables immediately and leave a boolean tombstone
    state.out = nil
    state["in"] = nil
    track.rxdesync = false
end

local function effective_window(win, scale)
    if type(scale) == "number" then
        return win * (2 ^ scale)
    end
    return win
end

-- Core Zapret2 callback: rxdesync(ctx, desync)
-- Arguments via --lua-desync=rxdesync[:key=val...]
--   mode=observe|window_guard   (default: observe; window_guard preserves Window Scale!)
--   guard_win=N                 (default: 1; th_win during handshake in window_guard mode)
--   guard_pkts=N                (default: 4; max outgoing packets clamped in window_guard mode)
--   cutoff=none|handshake       (default: none; handshake calls instance_cutoff(ctx) after ServerHello+data)
--   history=N                   (default: 32; max 64 SEQ slots per direction)
--   idle_timeout=N              (default: 300; seconds before logical timeout if dt advances)
--   quiet                       (suppress event logs)
--   debug                       (verbose state/record/window logging)
--   syslog                      (route logs to Zapret2 DLOG)
function M.process(ctx, desync)
    local dis = desync and desync.dis
    local tcp = dis and dis.tcp
    local track = desync and desync.track and desync.track.lua_state
    if not tcp or not track then
        return C_VERDICT_PASS
    end

    stats.packets_seen = stats.packets_seen + 1

    local state = track.rxdesync
    if state == false then
        -- Flow already finalized (FIN-ACK / RST / timeout)
        return C_VERDICT_PASS
    end

    local flags = tcp.th_flags or 0
    local syn = band(flags, C_TH_SYN) ~= 0
    local ack = band(flags, C_TH_ACK) ~= 0
    local fin = band(flags, C_TH_FIN) ~= 0
    local rst = band(flags, C_TH_RST) ~= 0
    local outgoing = desync.outgoing and true or false
    local direction = outgoing and "out" or "in"
    local dt = (desync.track.pos and desync.track.pos.dt) or 0

    if not state then
        local arg = desync.arg
        local mode = (arg and arg.mode) or "observe"
        if mode ~= "observe" and mode ~= "window_guard" and mode ~= "zwp_split" then
            mode = "observe"
        end
        local cutoff_mode = (arg and arg.cutoff) or "none"
        if cutoff_mode ~= "none" and cutoff_mode ~= "handshake" then
            cutoff_mode = "none"
        end

        next_flow_id = next_flow_id + 1
        stats.flows_created = stats.flows_created + 1
        stats.flows_active = stats.flows_active + 1

        state = {
            id = next_flow_id,
            phase = syn and "IDLE" or "MIDSTREAM",
            mode = mode,
            cutoff_mode = cutoff_mode,
            guard_win = parse_num_arg(arg, "guard_win", (mode == "zwp_split") and 2 or 1, 1, 65535),
            guard_pkts = parse_num_arg(arg, "guard_pkts", (mode == "zwp_split") and 3 or 4, 1, 32),
            guard_applied = 0,
            zwp_released = false,
            zwp_probes_seen = 0,
            zwp_max_wait_s = parse_num_arg(arg, "zwp_wait_ms", 600, 50, 5000) / 1000.0,
            zwp_start_dt = nil,
            history_size = parse_num_arg(arg, "history", 32, 4, 64),
            idle_timeout = parse_num_arg(arg, "idle_timeout", 300, 1, 86400),
            quiet = parse_bool_arg(arg, "quiet"),
            debug = parse_bool_arg(arg, "debug"),
            syslog = parse_bool_arg(arg, "syslog"),
            last_dt = dt,
            tls_client_hello = false,
            tls_server_hello = false,
            tls_version = nil,
            tls_records_in = 0,
            tls_records_out = 0,
            cutoff_triggered = false,
            closed = false,
            out = create_side(),
            ["in"] = create_side(),
        }
        track.rxdesync = state
    else
        -- Logical idle timeout check using monotonic conntrack dt
        if dt > 0 and state.last_dt and (dt - state.last_dt) > state.idle_timeout then
            close_flow(track, state, direction, "idle_timeout")
            return C_VERDICT_PASS
        end
        if dt > 0 then
            state.last_dt = dt
        end
    end

    local side = state[direction]
    local peer = state[outgoing and "in" or "out"]
    side.pkts = side.pkts + 1
    side.last_win = tcp.th_win or 0

    -- 1. RST handling -> immediate cleanup
    if rst then
        close_flow(track, state, direction, "rst_observed")
        return C_VERDICT_PASS
    end

    -- 2. TCP Handshake FSM & Window Scale tracking (scale is ALWAYS preserved!)
    if syn then
        if not side.syn_end then
            side.syn_end = seq_add(tcp.th_seq, 1)
            side.window_scale = parse_window_scale(tcp.options)
            if not ack and state.phase == "IDLE" then
                state.phase = "SYN_SENT"
            elseif ack and (state.phase == "SYN_SENT" or state.phase == "IDLE") then
                state.phase = "SYN_RECV"
            end
            emit(state, direction, ack and "syn_ack" or "syn", string.format(
                "window_scale=%s win=%d eff_win=%d",
                tostring(side.window_scale or "absent"),
                side.last_win,
                effective_window(side.last_win, side.window_scale)
            ))
        end
        if ack and peer.syn_end and seq_ge(tcp.th_ack, peer.syn_end) then
            side.syn_acked = true
        end
    elseif ack and (state.phase == "SYN_RECV" or state.phase == "SYN_SENT") then
        if peer.syn_end and peer.syn_acked and seq_ge(tcp.th_ack, peer.syn_end) then
            state.phase = "ESTABLISHED"
            emit(state, direction, "established", string.format(
                "scale_out=%s scale_in=%s",
                tostring(state.out.window_scale or "absent"),
                tostring(state["in"].window_scale or "absent")
            ))
        end
    end

    -- 3. Duplicate ACK tracking (RFC 9293)
    local payload = dis.payload
    local plen = payload and #payload or 0
    if ack and not syn and not fin and plen == 0 then
        if side.last_ack == tcp.th_ack then
            side.dup_ack_run = side.dup_ack_run + 1
            if side.dup_ack_run >= 2 then
                side.dup_acks = side.dup_acks + 1
                stats.dup_acks_detected = stats.dup_acks_detected + 1
                if state.debug then
                    emit(state, direction, "dup_ack", "run=" .. side.dup_ack_run)
                end
            end
        else
            side.last_ack = tcp.th_ack
            side.dup_ack_run = 0
        end
    elseif ack then
        side.last_ack = tcp.th_ack
        side.dup_ack_run = 0
    end

    -- 4. Payload, Retransmit/OOO, and TLS Record Identification
    if not syn and plen > 0 then
        side.bytes = side.bytes + plen
        local is_retrans, is_ooo, should_log_retrans =
            observe_segment(side, tcp.th_seq, plen, state.history_size)
        if should_log_retrans then
            emit(state, direction, "retransmit", string.format(
                "count=%d payload_bytes=%d", side.retransmits, plen
            ))
        elseif is_ooo and state.debug then
            emit(state, direction, "out_of_order", string.format(
                "count=%d payload_bytes=%d", side.ooo, plen
            ))
        end

        -- TLS record inspection: zero-allocation fast path once handshake is complete (unless debug)
        if state.phase == "DATA_TRANSFER" and not state.debug then
            if plen >= 5 then
                local ctype = string.byte(payload, 1)
                if ctype >= 20 and ctype <= 23 then
                    if outgoing then
                        state.tls_records_out = state.tls_records_out + 1
                    else
                        state.tls_records_in = state.tls_records_in + 1
                    end
                end
            end
        else
            local l7 = desync.l7payload
            local rec = parse_tls_record(payload)
            local frag_reassembled = false

            -- Bounded 6-byte TLS header reassembly for fragmented handshake records (e.g., 1-byte ZWP 0x16 + 03 03 ...)
            if not rec then
                local need_hs = (outgoing and not state.tls_client_hello) or ((not outgoing) and not state.tls_server_hello)
                if need_hs then
                    if side.tls_hdr_buf then
                        if tcp.th_seq == side.tls_hdr_seq then
                            local need = 6 - #side.tls_hdr_buf
                            if need > 0 then
                                side.tls_hdr_buf = side.tls_hdr_buf .. string.sub(payload, 1, need)
                                side.tls_hdr_seq = seq_add(tcp.th_seq, math.min(plen, need))
                            end
                            if #side.tls_hdr_buf >= 6 then
                                rec = parse_tls_record(side.tls_hdr_buf)
                                frag_reassembled = (rec ~= nil)
                                side.tls_hdr_buf = nil
                                side.tls_hdr_seq = nil
                            end
                        else
                            -- Out-of-order or gap: discard partial prefix safely
                            side.tls_hdr_buf = nil
                            side.tls_hdr_seq = nil
                        end
                    elseif plen < 6 then
                        local first_b = string.byte(payload, 1)
                        if first_b == 22 then -- TLS Handshake record start fragmented under 6 bytes
                            side.tls_hdr_buf = payload
                            side.tls_hdr_seq = seq_add(tcp.th_seq, plen)
                        end
                    end
                end
            else
                side.tls_hdr_buf = nil
                side.tls_hdr_seq = nil
            end

            if rec then
                if outgoing then
                    state.tls_records_out = state.tls_records_out + 1
                else
                    state.tls_records_in = state.tls_records_in + 1
                end
                if not state.tls_version then
                    state.tls_version = string.format("%d.%d", rec.version_major, rec.version_minor)
                end
                if state.debug then
                    emit(state, direction, "tls_record", string.format(
                        "type=%s hs=%s ver=%d.%d len=%d%s",
                        rec.content_name,
                        rec.handshake_name or "none",
                        rec.version_major, rec.version_minor,
                        rec.record_len,
                        frag_reassembled and " fragmented=1" or ""
                    ))
                end
            end

            local is_ch = (l7 == "tls_client_hello") or (rec and rec.handshake_type == 1 and outgoing)
            local is_sh = (l7 == "tls_server_hello") or (rec and rec.handshake_type == 2 and not outgoing)

            if is_ch and not state.tls_client_hello then
                state.tls_client_hello = true
                side.tls_hdr_buf = nil
                side.tls_hdr_seq = nil
                if state.phase == "ESTABLISHED" or state.phase == "MIDSTREAM" or state.phase == "SYN_RECV" then
                    state.phase = "TLS_CLIENT_HELLO"
                end
                emit(state, direction, "tls_client_hello", string.format(
                    "source=%s bytes=%d",
                    frag_reassembled and "frag_parser" or ((l7 == "tls_client_hello") and "zapret_and_parser" or "parser"),
                    plen
                ))
            elseif is_sh and not state.tls_server_hello then
                state.tls_server_hello = true
                side.tls_hdr_buf = nil
                side.tls_hdr_seq = nil
                state.phase = "TLS_SERVER_HELLO"
                emit(state, direction, "tls_server_hello", string.format(
                    "source=%s bytes=%d record_len=%d",
                    frag_reassembled and "frag_parser" or ((l7 == "tls_server_hello") and "zapret_and_parser" or "parser"),
                    plen,
                    rec and rec.record_len or 0
                ))
            elseif state.tls_server_hello and state.phase == "TLS_SERVER_HELLO"
                and ((rec and rec.content_type == 23) or side.bytes > 4096) then
                state.phase = "DATA_TRANSFER"
                if state.debug then
                    emit(state, direction, "data_transfer", "bytes=" .. side.bytes)
                end
            end
        end
    end

    -- 5. Experimental scale-preserving modes: window_guard & zwp_split
    --    NEVER modifies TCP_KIND_SCALE in SYN/SYN-ACK.
    local verdict = C_VERDICT_PASS
    if state.mode == "window_guard" and outgoing and not syn and not fin
        and not state.tls_server_hello and state.guard_applied < state.guard_pkts then
        local orig_win = tcp.th_win or 0
        if orig_win > state.guard_win then
            tcp.th_win = state.guard_win
            state.guard_applied = state.guard_applied + 1
            stats.packets_modified = stats.packets_modified + 1
            verdict = C_VERDICT_MODIFY
            if state.debug then
                emit(state, direction, "window_guard", string.format(
                    "win=%d->%d scale=%s eff_win=%d applied=%d",
                    orig_win, state.guard_win,
                    tostring(side.window_scale or "absent"),
                    effective_window(state.guard_win, side.window_scale),
                    state.guard_applied
                ))
            end
        end
    elseif state.mode == "zwp_split" and not fin then
        -- RFC 7323 §2.2 + RFC 9293 §3.8.6.1 experimental prototype:
        -- 1) SYN: preserve TCP_KIND_SCALE untouched, set unscaled th_win=2 (2 bytes!).
        -- 2) Pre-ServerHello outgoing ACK/ClientHello: set th_win=0 so right edge stays <= 2 bytes.
        -- 3) On first incoming server payload (1..2 bytes or ServerHello), release immediately & let OS restore 16 MiB window!
        if outgoing and syn and not ack then
            local orig_win = tcp.th_win or 0
            local syn_win = state.guard_win -- default 1 or 2 (unscaled in SYN per RFC 7323 §2.2)
            if orig_win > syn_win then
                tcp.th_win = syn_win
                stats.packets_modified = stats.packets_modified + 1
                verdict = C_VERDICT_MODIFY
                if state.debug then
                    emit(state, direction, "zwp_syn_win", string.format(
                        "win=%d->%d scale=%s eff_win=%d",
                        orig_win, syn_win, tostring(side.window_scale or "absent"), syn_win
                    ))
                end
            end
        elseif not outgoing and not syn and not state.zwp_released and state.zwp_start_dt then
            if plen > 0 then
                state.zwp_probes_seen = state.zwp_probes_seen + 1
                state.zwp_released = true
                if state.debug then
                    local b1 = string.byte(payload, 1)
                    local b2 = plen >= 2 and string.byte(payload, 2) or 0
                    emit(state, direction, "zwp_rx_chunk", string.format(
                        "plen=%d prefix=0x%02x%02x dt_ms=%.1f",
                        plen, b1, b2, (dt - state.zwp_start_dt) * 1000.0
                    ))
                end
            elseif (dt - state.zwp_start_dt) >= state.zwp_max_wait_s then
                -- Fallback release on 0-byte probe or persist-timer expiry
                state.zwp_released = true
                if state.debug then
                    emit(state, direction, "zwp_zero_probe_release", string.format(
                        "dt_ms=%.1f", (dt - state.zwp_start_dt) * 1000.0
                    ))
                end
            end
        elseif outgoing and not syn and not state.zwp_released and not state.tls_server_hello
            and state.guard_applied < state.guard_pkts then
            -- RFC 9293 safety: never hold zero-window during loss recovery / retransmission
            if side.retransmits > 0 then
                state.zwp_released = true
                if state.debug then
                    emit(state, direction, "zwp_retransmit_release", "retrans=" .. side.retransmits)
                end
            elseif state.zwp_start_dt and (dt - state.zwp_start_dt) >= state.zwp_max_wait_s then
                state.zwp_released = true
                if state.debug then
                    emit(state, direction, "zwp_timeout_release", string.format(
                        "dt_ms=%.1f", (dt - state.zwp_start_dt) * 1000.0
                    ))
                end
            else
                if not state.zwp_start_dt then state.zwp_start_dt = dt end
                local orig_win = tcp.th_win or 0
                if orig_win > 0 then
                    tcp.th_win = 0
                    state.guard_applied = state.guard_applied + 1
                    stats.packets_modified = stats.packets_modified + 1
                    verdict = C_VERDICT_MODIFY
                    if state.debug then
                        emit(state, direction, "zwp_zero_win", string.format(
                            "win=%d->0 scale=%s applied=%d",
                            orig_win, tostring(side.window_scale or "absent"), state.guard_applied
                        ))
                    end
                end
            end
        end
    end

    -- 6. FIN & graceful close tracking
    if fin and not side.fin_end then
        side.fin_end = seq_add(tcp.th_seq, plen + 1)
        state.phase = "CLOSING"
        emit(state, direction, "fin")
    end
    if ack and peer.fin_end and seq_ge(tcp.th_ack, peer.fin_end) then
        peer.fin_acked = true
    end
    if side.fin_acked and peer.fin_acked then
        close_flow(track, state, direction, "fin_acknowledged")
        return verdict
    end

    -- 7. Optional C-level fast-path cutoff after TLS handshake completes
    --    Calls native Zapret2 instance_cutoff(ctx) so bulk data transfer incurs ZERO Lua overhead.
    local zwp_done = (state.mode == "zwp_split" and state.zwp_released
        and (state.tls_records_out >= 2 or state["in"].bytes > 4096))
    if state.cutoff_mode == "handshake" and not state.cutoff_triggered
        and state.tls_client_hello
        and ((state.tls_server_hello and state.phase == "DATA_TRANSFER") or zwp_done) then
        state.cutoff_triggered = true
        stats.flows_cutoff = stats.flows_cutoff + 1
        emit(state, direction, "cutoff", string.format(
            "reason=%s scale_out=%s scale_in=%s",
            zwp_done and "zwp_handshake_complete" or "handshake_complete",
            tostring(state.out.window_scale or "absent"),
            tostring(state["in"].window_scale or "absent")
        ))
        if ctx and type(instance_cutoff) == "function" then
            instance_cutoff(ctx)
        end
    end

    return verdict
end

-- Expose helpers for unit tests & diagnostics
M.seq_add = seq_add
M.seq_diff = seq_diff
M.parse_tls_record = parse_tls_record
M.parse_window_scale = parse_window_scale
M.effective_window = effective_window
M.get_stats = function() return stats end
M.reset_stats = function()
    next_flow_id = 0
    for k in pairs(stats) do stats[k] = 0 end
end

-- Register global Zapret2 callback symbol
function rxdesync(ctx, desync)
    return M.process(ctx, desync)
end

-- Return module table only for standalone require(); Zapret2 v1.0.7 --lua-init expects 0 return values.
if not NFQWS2_COMPAT_VER then
    return M
end
