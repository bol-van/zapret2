# Per-application profiles on Windows

`winws2` can assign a named desync profile to an executable. The executable is matched by its normalized full path, case-insensitively; paths in the rules file must be UTF-8. WinDivert Flow events provide the owning PID and 5-tuple; `winws2` joins that flow to network-layer packets and applies the selected profile. When a process or flow cannot be identified, the normal global profile list is used.

## Define profiles

Create named profiles with `--new=<name>`, then configure each profile as usual:

```bat
winws2.exe ^
  --lua-init=@lua/zapret-lib.lua ^
  --lua-init=@lua/zapret-antidpi.lua ^
  --new=browser ^
  --filter-tcp=80,443 ^
  --lua-desync=multisplit ^
  --new=messenger ^
  --filter-tcp=443 ^
  --filter-udp=443 ^
  --payload=tls_client_hello ^
  --lua-desync=fake:blob=fake_default_tls:badsum ^
  --payload=quic_initial ^
  --lua-desync=fake:blob=fake_default_quic:repeats=2 ^
  --app-profile-file=app-profiles.txt ^
  --wf-tcp-out=80,443 ^
  --wf-udp-out=443
```

Put one `full-exe-path=profile-name` rule per line in `app-profiles.txt`:

```text
C:\Program Files\Browser\browser.exe=browser
C:\Apps\Messenger\messenger.exe=messenger
```

Blank lines and lines beginning with `#` are ignored. Rules can also be specified directly on the command line, for example `--app-profile=C:\Apps\game.exe=game`. If the same executable is configured more than once, the last rule wins.

Profiles referenced by app rules are reserved for those apps and skipped by the ordinary global profile search. Keep a separate profile for global fallback if you want unmatched applications to use a non-default strategy. The app profile's own port, hostlist, IP set, and protocol filters still apply; when they do not match, that packet falls back to the global rules.

## Limits

- Run `winws2` elevated so it can install/use the WinDivert driver and query process image paths.
- Rules match the executable path, not a fixed PID. This handles normal restarts and avoids PID reuse issues.
- Flow events that occurred before `winws2` started cannot be recovered. Existing connections and packets whose process path cannot be queried use global rules; reconnect the application after starting `winws2`.
- A profile is cached for the connection after app ownership is identified. If the first packet arrives before its Flow event, it may initially use global rules; later packets switch to the app profile once the event is recorded.
- The flow table holds up to 8,192 app-matched flows. When it is full, new app flows use global rules; existing flow mappings are kept until their delete events arrive.
- TCP/UDP flows without a matching app rule use global rules. Other IP protocols are not assigned to an app profile.
- This is Windows-only; Linux/BSD profile selection is unchanged.
