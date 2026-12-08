# Process lists in Windows profiles

`winws2` can match a profile against the executable name reported by a WinDivert Flow event. Names are matched case-insensitively by basename, so `C:\Apps\Browser\browser.exe` is listed as `browser.exe`. If the process cannot be identified, profiles with `--filter-applist` do not match and ordinary profiles remain available as fallback.

## Define process lists

Use `--applist=<name>:<exe1>,<exe2>` for an inline list, or `--applist=<name>:@<filename>` for a file containing one executable name per line. Blank lines and lines beginning with `#` are ignored. Repeated `--applist` options with the same name add entries to that list.

```bat
winws2.exe ^
  --lua-init=@lua/zapret-lib.lua ^
  --lua-init=@lua/zapret-antidpi.lua ^
  --applist=browsers:chrome.exe,firefox.exe ^
  --applist=messengers:@messengers.txt ^
  --new=browsers ^
  --filter-applist=browsers ^
  --filter-tcp=80,443 ^
  --payload=tls_client_hello ^
  --lua-desync=multisplit ^
  --new=messengers ^
  --filter-applist=messengers ^
  --filter-tcp=443 ^
  --filter-udp=443 ^
  --payload=tls_client_hello ^
  --lua-desync=fake:blob=fake_default_tls:badsum ^
  --payload=quic_initial ^
  --lua-desync=fake:blob=fake_default_quic:repeats=2 ^
  --wf-tcp-out=80,443 ^
  --wf-udp-out=443
```

`messengers.txt`:

```text
telegram.exe
signal.exe
```

`--filter-applist=name1,name2` matches processes present in either list. Prefix the value with `~` to match identified processes absent from all listed sets, for example `--filter-applist=~browsers,messengers`. If an executable can belong to multiple groups, the first matching profile in command-line order wins, as with other profile filters.

Add ordinary profiles after the process-specific profiles for global fallback. For example, a profile without `--filter-applist` can handle unmatched applications and traffic whose process could not be identified.

## Limits

- Run `winws2` elevated so it can install/use the WinDivert driver. Process lookup first uses `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` and `QueryFullProcessImageNameW`, then tries the undocumented `NtQuerySystemInformation(SystemProcessIdInformation)` by PID. If both fail, profiles with `--filter-applist` do not match and ordinary profiles remain available.
- Matching uses the executable basename, not a PID or full path. Two applications with the same exe filename cannot be distinguished.
- Flow events that occurred before `winws2` started cannot be recovered. Existing connections and packets received before their Flow event use fallback profiles until ownership becomes available; reconnect the application after starting `winws2` for immediate process-filter matching.
- The Flow table contains only active flows belonging to a configured applist. Entries are removed on their matching Flow delete event.
- Only TCP and UDP packet flows are matched to process names. This is Windows-only; Linux/BSD profile selection is unchanged.
