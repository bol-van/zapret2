-- The returned function receives the lower-case SNI, without a trailing dot.
-- Return the first-byte timeouts in milliseconds, one per extra attempt.
-- No return value (or an empty table) disables retries for this name.
local suffix = "video.example.org"

return function(host)
    if host == suffix or host:sub(-#suffix - 1) == "." .. suffix then
        return {500, 500}
    end
end
