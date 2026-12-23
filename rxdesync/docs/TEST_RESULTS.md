# Результаты лабораторных испытаний и бенчмарков RXDESYNC 0.1.0-alpha

## 1. Среда испытаний

- **ОС:** Windows 11 x64 (запуск с правами администратора для WinDivert).
- **Движок:** `winws2.exe` v1.0.9 (`7ed891086e276c9b749825d4d4b4d4e23180a593`, `lua_compat_ver 6`, LuaJIT 2.1.1756211046 OpenResty, JIT ON).
- **OpenSSL:** `C:\Program Files\Git\usr\bin\openssl.exe` (временный самоподписанный RSA-2048 сертификат на каждый запуск).
- **Python:** Python 3.15.0 (метрики CPU и Peak Working Set `winws2.exe` сняты напрямую через Win32 API `GetProcessTimes` и `GetProcessMemoryInfo`; сетевые счётчики TCP — через Winsock `SIO_TCP_INFO` / `TCP_INFO_v0`).
- **Область перехвата:** строго локальный loopback `127.0.0.1` на эфемерном порту стенда (`loopback and tcp and ip.SrcAddr == 127.0.0.1 and ip.DstAddr == 127.0.0.1 and (tcp.SrcPort == <P> or tcp.DstPort == <P>)`).

## 2. Автоматизированные модульные тесты

| Среда | Команда | Результат |
|---|---|---|
| Lua 5.4 (`wasmoon 1.16.0`) | `node ... tests/test_rxdesync.lua` | **PASS** (5037 assertions, рост памяти после 5000 потоков < 32 КиБ) |
| LuaJIT 2.1 внутри `winws2.exe` | `--lua-init=@lua/rxdesync.lua --lua-init=@tests/test_rxdesync.lua` | **PASS** (все 7 групп проверок, включая прогрев JIT-трасс, 32-бит wraparound, несвязанные ISN, RST/FIN GC, `window_guard` и `cutoff`) |

## 3. Функциональные испытания с `winws2.exe` (`logs/lab_tests_result.json`)

Команда запуска:
```powershell
python tests\benchmark.py --winws2 ..\..\work\winws2-release\winws2.exe --openssl "C:\Program Files\Git\usr\bin\openssl.exe" --lab-only --out logs\lab_tests_result.json
```

| Тест | Статус | Ключевые подтверждённые наблюдения |
|---|---|---|
| IPv4 TLS 1.2 (`observe`) | **PASS** | 1 МиБ проверен побайтово; `reinject unmodified`; зафиксированы `SYN (scale=8)`, `SYN-ACK (scale=8)`, `ESTABLISHED`, `ClientHello` (183 Б), `ServerHello` (1227 Б, `record_len=65`), `FIN`, `closed (fin_acknowledged)`; `bytes_retransmitted=0`. |
| IPv4 TLS 1.3 (`observe`) | **PASS** | 1 МиБ проверен побайтово; `reinject unmodified`; зафиксированы `SYN/SYN-ACK (scale=8)`, `ClientHello` (1469 Б), `ServerHello` (2472 Б, `record_len=1210`), `DATA_TRANSFER`, `FIN`, `closed (fin_acknowledged)`. |
| IPv4 TLS 1.3 (`window_guard` + `cutoff=handshake`) | **PASS** | 2 МиБ проверены побайтово; `scale_out=8, scale_in=8` **сохранены**; на 2 исходящих пакетах `th_win` ограничен до `1` (`eff_win=256`); сервер реально фрагментировал `ServerHello` (`record_len=1210`) до сегмента **256 байт** (`bytes=256`); после рукопожатия сработал `event=cutoff reason=handshake_complete`. |
| Контролируемая потеря сегмента (retransmit) | **PASS** | Вспомогательный колбэк отбросил ровно 1 серверный сегмент; Winsock `TCP_INFO_v0` зафиксировал `bytes_retransmitted=2472`; `rxdesync` синхронно выдал `event=retransmit count=1 payload_bytes=2472`; все 2 МиБ доставлены без повреждений. |
| Аварийный сброс `RST` (`SO_LINGER=1,0`) | **PASS** | Состояние немедленно очищено (`track.rxdesync = false`), слабая Lua-ссылка подтвердила сборку мусора (`PASS: live RST cleared and GC collected rxdesync state`). |
| Тайм-аут conntrack (`--ctrack-timeouts=1:1:1`) | **PASS** | Бездействующее открытое соединение удалено движком через 11 с при новом подключении; слабая Lua-ссылка подтвердила сборку состояния. |
| 8 параллельных соединений + длительное соединение (2,5 с) | **PASS** | 8 МиБ в 8 потоках + 2,506 с потоковой передачи; 9/9 соединений завершены штатно (`fin_acknowledged`), 0 ошибок целостности. |
| IPv6 loopback (`::1`) | **SKIPPED (OS BLOCKED)** | ОС вернула `WinError 10013` (`PermissionError`) на базовом `socket.connect(("::1", port))` до запуска TLS/winws2. Тест честно не помечен как пройденный. |

## 4. Проверка гипотезы на программной модели анализатора (`dpi_window_model`)

Модель проверяет наличие 3-байтовой сигнатуры TLS-записи `16 03 03` в префиксе ответа сервера, ограниченном эффективным окном клиента `th_win * 2^scale`:

| Конфигурация | `th_win` | `scale` | Эффективное окно | Видимый префикс (hex) | Сигнатура `16 03 03` найдена |
|---|---:|---:|---:|---|---|
| `wssize 1:0` | 1 | 0 | 1 Б | `16` | **Нет** (`false`) |
| `wssize 1:1` | 1 | 1 | 2 Б | `1603` | **Нет** (`false`) |
| `wssize 1:2` | 1 | 2 | 4 Б | `16030300` | Да (`true`) |
| `rxdesync window_guard` (сохранённый `scale=8`) | 1 | 8 | 256 Б | `160303007a02...` | Да (`true`) |
| Штатная ОС (`scale=8`) | 256 | 8 | 65536 Б | `160303007a02...` | Да (`true`) |

**Вывод модели:** сохранение исходного `scale=8` принципиально не позволяет сжать окно до ≤2 байт, поэтому `window_guard` не является заменой `wssize 1:1` для сценария «скрыть 3 байта `16 03 03`». Однако `window_guard` позволяет фрагментировать крупный `ServerHello`/сертификат (TLS 1.2) до `2^scale` байт без необратимой деградации скорости и без `wssize_fixer`.

## 5. Сравнительное тестирование производительности (`logs/benchmark_result.json`)

Методика: IPv4 loopback, TLS 1.3, 5 прогонов × 64 МиБ на каждый из 6 режимов (всего 30 передач = 1,92 ГиБ проверенных данных), циклический сдвиг порядка режимов между попытками для снижения влияния прогрева.

Команда запуска:
```powershell
python tests\benchmark.py --winws2 ..\..\work\winws2-release\winws2.exe --openssl "C:\Program Files\Git\usr\bin\openssl.exe" --bench-only --runs 5 --mib 64 --out logs\benchmark_result.json
```

| Режим | Медиана, Гбит/с | Диапазон (мин–макс), Гбит/с | σ, Гбит/с | Handshake, мс | CPU `winws2`, с | Пик RAM `winws2`, МиБ | Отн. `passthrough` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `direct` (прямое TCP/TLS) | **8,570** | 1,461–8,952 | 3,233 | 2,197 | — | — | — |
| `passthrough` (`winws2` + пустой Lua) | **3,540** | 3,059–3,604 | 0,231 | 2,732 | 0,1094 | 11,43 | 0,00% |
| `rxprobe` (`quiet=1`) | **3,469** | 2,966–3,753 | 0,297 | 2,657 | 0,1250 | 12,15 | −2,01% |
| `rxdesync_observe` (полный поток, `cutoff=none`) | **3,136** | 2,964–3,199 | 0,092 | 2,598 | 0,1250 | 12,75 | −11,41% |
| **`rxdesync_cutoff`** (`cutoff=handshake`) | **5,262** | 4,601–6,166 | 0,558 | 2,730 | **0,0469** | **11,03** | **+48,64%** |
| **`rxdesync_wguard`** (`window_guard` + `cutoff=handshake`) | **6,665** | 4,617–6,864 | 1,057 | 2,504 | **0,0625** | **11,03** | **+88,28%** |

### Анализ результатов и оптимизация

1. **Накладные расходы на пакет в режиме `cutoff=none`:** после устранения аллокаций таблиц в `parse_tls_record` на фазе `DATA_TRANSFER` (zero-allocation fast-path) медиана `rxdesync_observe` выросла с `2,969` до `3,136` Гбит/с, а разброс снизился до `σ = 0,092` Гбит/с. Разница в −11,4% от `passthrough` обусловлена тем, что `rxdesync_observe` поддерживает полную FSM, кольцевой буфер SEQ/OOO и счётчики дублирующих ACK на каждом пакете.
2. **Эффект нативного `instance_cutoff(ctx)` (`cutoff=handshake`):** отключение Lua-колбэка сразу после завершения TLS-рукопожатия переводит оставшиеся ~64 МиБ трафика на быстрый C-путь в `desync.c` (`b_lua_in_cutoff` / `b_lua_out_cutoff`) без создания Lua-таблиц `dis`/`track`. Результат: **+48,6% — +88,3% скорости относительно даже пустого Lua `passthrough`**, снижение CPU `winws2` в **1,75×–2,3×** и пиковой памяти до **11,03 МиБ**.
3. **Погрешность и ограничения стенда:** прогоны на loopback короткие (0,06–0,18 с), поэтому единичные всплески планировщика Windows (например, 1 прогон `direct` на 1,461 Гбит/с) заметно влияют на σ, но не искажают медиану. Показатели loopback не следует напрямую переносить на WAN или роутеры Keenetic/Netcraze с ограниченным CPU.
