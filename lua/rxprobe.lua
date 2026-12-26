-- rxprobe 0.2.0-alpha (Zapret2 passive observer, bundled for baseline comparison in rxdesync).
-- Preserved functionally identical to outputs/rxprobe/lua/rxprobe-zapret.lua with portable bitand fallback.
local history_size = 32
local next_flow = 0
local sequence_space = 4294967296

local C_TH_FIN         = TH_FIN         or 0x01
local C_TH_SYN         = TH_SYN         or 0x02
local C_TH_RST         = TH_RST         or 0x04
local C_TH_ACK         = TH_ACK         or 0x10
local C_TCP_KIND_SCALE = TCP_KIND_SCALE or 3
local C_VERDICT_PASS   = VERDICT_PASS   or 0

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

local function emit(state, direction, event, details)
    local line = string.format("rxprobe flow=%d direction=%s event=%s%s",
        state.id, direction, event, details and " " .. details or "")
    if state.syslog and type(DLOG) == "function" then
        DLOG(line .. "\n")
    else
        print(line)
        if io and io.stdout then io.stdout:flush() end
    end
end

local function window_scale(options)
    for _, option in ipairs(options or {}) do
        if option.kind == C_TCP_KIND_SCALE then
            if type(option.data) ~= "string" or #option.data ~= 1 then
                return "invalid"
            end
            return tostring(string.byte(option.data))
        end
    end
    return "absent"
end

local function observe_data(side, seq, length)
    local history = side.history
    if not history then
        history = { keys = {}, lengths = {}, next_slot = 1, repeats = 0, log_at = 1 }
        side.history = history
    end
    local previous_length = history.lengths[seq]
    if previous_length == length then
        history.repeats = history.repeats + 1
        if history.repeats == history.log_at then
            history.log_at = history.log_at * 2
            return history.repeats
        end
    else
        if not previous_length then
            local slot = history.next_slot
            local evicted = history.keys[slot]
            if evicted then history.lengths[evicted] = nil end
            history.keys[slot] = seq
            history.next_slot = slot % history_size + 1
        end
        history.lengths[seq] = length
    end
end

local function close_state(track, state, direction, reason)
    if not state.quiet then
        emit(state, direction, "closed", "reason=" .. reason)
    end
    track.rxprobe = false
end

function rxprobe(_, desync)
    local tcp = desync.dis and desync.dis.tcp
    local track = desync.track and desync.track.lua_state
    if not tcp or not track then return C_VERDICT_PASS end

    local state = track.rxprobe
    if state == false then return C_VERDICT_PASS end
    local flags = tcp.th_flags
    local syn = band(flags, C_TH_SYN) ~= 0
    local ack = band(flags, C_TH_ACK) ~= 0
    local fin = band(flags, C_TH_FIN) ~= 0
    local direction = desync.outgoing and "out" or "in"
    if not state then
        next_flow = next_flow + 1
        state = {
            id = next_flow, out = {}, ["in"] = {},
            phase = syn and "opening" or "midstream",
            quiet = desync.arg and desync.arg.quiet ~= nil,
            syslog = desync.arg and desync.arg.syslog ~= nil,
        }
        track.rxprobe = state
    end
    if band(flags, C_TH_RST) ~= 0 then
        close_state(track, state, direction, "rst_observed")
        return C_VERDICT_PASS
    end
    local side = state[direction]
    local peer = state[desync.outgoing and "in" or "out"]
    if syn then
        if not side.syn_end then
            side.syn_end = (tcp.th_seq + 1) % sequence_space
            if not state.quiet then
                emit(state, direction, ack and "syn_ack" or "syn",
                    "window_scale=" .. window_scale(tcp.options))
            end
        end
        if ack and peer.syn_end
            and (tcp.th_ack - peer.syn_end) % sequence_space < sequence_space / 2 then
            side.syn_ack = true
        end
    elseif ack and state.phase == "opening" and side.syn_end and peer.syn_ack
        and (tcp.th_ack - peer.syn_end) % sequence_space < sequence_space / 2 then
        state.phase = "established"
        if not state.quiet then emit(state, direction, "established") end
    end

    local payload_type = desync.l7payload
    if (payload_type == "tls_client_hello" or payload_type == "tls_server_hello")
        and not state[payload_type] then
        state[payload_type] = true
        if not state.quiet then
            emit(state, direction, payload_type, "source=zapret_classifier")
        end
    end

    local length = desync.dis.payload and #desync.dis.payload or 0
    if not syn and length > 0 then
        local repeats = observe_data(side, tcp.th_seq, length)
        if repeats and not state.quiet then
            emit(state, direction, "retransmit_candidate",
                string.format("count=%d payload_bytes=%d", repeats, length))
        end
    end
    if fin and not side.fin_end then
        side.fin_end = (tcp.th_seq + length + 1) % sequence_space
        state.phase = "closing"
        if not state.quiet then emit(state, direction, "fin") end
    end
    if ack and peer.fin_end
        and (tcp.th_ack - peer.fin_end) % sequence_space < sequence_space / 2 then
        peer.fin_acked = true
    end
    if side.fin_acked and peer.fin_acked then
        close_state(track, state, direction, "fin_acknowledged")
    end
    return C_VERDICT_PASS
end
