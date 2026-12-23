# Архитектура RXDESYNC 0.1.0-alpha и аудит Lua API Zapret2

## 1. Аудит Lua API Zapret2 (`v1.0.9`, `lua_compat_ver 6`)

Проверены исходники `work/zapret2` (коммит `60718142` и релиз `v1.0.9` / `7ed89108`):

- **Движок и интерпретатор:** `winws2.exe` v1.0.9 использует LuaJIT 2.1 (OpenResty, JIT включён, `NFQWS2_COMPAT_VER = 6`).
- **Контракт колбэка (`nfq2/desync.c#L892-L1060`):** `function rxdesync(ctx, desync)` получает контекст `ctx` и таблицу `desync`:
  - `desync.outgoing` (`bool`) — направление пакета (`true` = исходящий, `false` = входящий).
  - `desync.dis` (`nfq2/lua.c`) — разобранные заголовки `ip` / `ip6`, `tcp` (`th_flags`, `th_seq`, `th_ack`, `th_win`, `options`) и сырая нагрузка `payload` (`string`).
  - `desync.l7payload` (`string`) — результат встроенного классификатора (`tls_client_hello`, `tls_server_hello`, `empty` и др.).
  - `desync.track` (`nfq2/lua.c#L1724-L1785`) — запись conntrack: `lua_state` (персистентная таблица на время жизни соединения), `pos.dt` (монотонное время от старта потока в секундах), `pos.client` / `pos.server` (`scale`, `winsize`, `mss`), `hostname`.
  - `desync.arg` — строковые аргументы из `--lua-desync=rxdesync:k=v:...`.
- **Управление потоком и производительность (`nfq2/desync.c#L962-L974`, `nfq2/lua.c#L903`):**
  - Возвращаемые вердикты: `VERDICT_PASS`, `VERDICT_MODIFY`, `VERDICT_DROP`.
  - `instance_cutoff(ctx[, dir])` помечает экземпляр функции как завершённый для потока. Когда все функции профиля достигли cutoff, C-код выставляет `ctrack->b_lua_in_cutoff` / `b_lua_out_cutoff` и на всех последующих пакетах возвращает `VERDICT_PASS` **в C до создания Lua-таблиц `dis`/`track`**.
- **Вывод по модификации C-кода:** вся архитектура `rxdesync` (FSM, SEQ/ACK, парсинг TLS-записей, сохранение Window Scale, `window_guard`, `instance_cutoff`, ограничение памяти) реализуется **исключительно на Lua без изменения C-кода Zapret2**. Модификация C-кода понадобилась бы только для переноса перехвата из WinDivert-очереди в ядро (что невозможно на уровне Lua) или для пересчёта состояния за пределами conntrack.

## 2. Конечный автомат состояний (FSM) `rxdesync`

```mermaid
stateDiagram-v2
    [*] --> IDLE: SYN (out)
    [*] --> MIDSTREAM: первый пакет без SYN
    IDLE --> SYN_SENT: SYN (out)
    SYN_SENT --> SYN_RECV: SYN+ACK (in)
    SYN_RECV --> ESTABLISHED: ACK >= peer.syn_end (out)
    ESTABLISHED --> TLS_CLIENT_HELLO: ClientHello (out)
    MIDSTREAM --> TLS_CLIENT_HELLO: ClientHello (out)
    TLS_CLIENT_HELLO --> TLS_SERVER_HELLO: ServerHello (in)
    TLS_SERVER_HELLO --> DATA_TRANSFER: TLS AppData (0x17) / >4 KiB
    DATA_TRANSFER --> CLOSING: FIN
    CLOSING --> CLOSED: оба FIN подтверждены (ACK)
    SYN_SENT --> RESET: RST
    SYN_RECV --> RESET: RST
    ESTABLISHED --> RESET: RST
    TLS_CLIENT_HELLO --> RESET: RST
    TLS_SERVER_HELLO --> RESET: RST
    DATA_TRANSFER --> RESET: RST
    CLOSING --> RESET: RST
    CLOSED --> [*]: track.rxdesync = false
    RESET --> [*]: track.rxdesync = false
```

## 3. Ключевые компоненты реализации (`lua/rxdesync.lua`)

1. **Направления и 32-битная арифметика SEQ/ACK (RFC 9293):**
   - Отдельные структуры `state.out` и `state["in"]`.
   - Безопасное сравнение с учётом переполнения 32 бит (`seq_diff(a, b)` в диапазоне `[-2^31, 2^31 - 1]`).
   - Проверка 3-го пакета рукопожатия выполняется строго по `seq_ge(tcp.th_ack, peer.syn_end)` (исправляет дефект сравнения с `side.syn_end` при несвязанных случайных ISN).
2. **Идентификация TLS-записей:**
   - На этапе рукопожатия (и в режиме `debug=1`) выполняется прямой разбор 5-байтового заголовка TLS-записи (`0x14..0x17`, версия `3.0..3.4`, длина ≤ 18432, тип рукопожатия `0x01`/`0x02`), перекрёстно проверяемый с `desync.l7payload`.
   - В состоянии `DATA_TRANSFER` (при `debug=0`) используется zero-allocation fast-path через `string.byte(payload, 1)` без создания промежуточных таблиц.
3. **Повторные передачи, OOO и Duplicate ACK:**
   - Кольцевой буфер `history` (по умолчанию 32 слота, максимум 64) на направление, выделяется лениво только при появлении данных.
   - Фиксирует точные повторы (`retransmits`), сегменты левее `max_seq_end` (`ooo`) и серии дублирующих пустых ACK (`dup_acks`).
4. **Режимы работы и сохранение Window Scale:**
   - `mode=observe` (по умолчанию): пассивный режим (`VERDICT_PASS`), TCP Window Scale и `th_win` не изменяются.
   - `mode=window_guard`: **сохраняет исходный `TCP_KIND_SCALE` в SYN/SYN-ACK** (никогда не понижает `scale`). На первых `guard_pkts` (по умолчанию 4) исходящих пакетах до прихода `ServerHello` временно уменьшает `th_win` до `guard_win` (по умолчанию 1). После `ServerHello` модификация автоматически прекращается — ОС сразу продолжает работу с нативным большим окном и исходным `scale`, **без необходимости в `wssize_fixer`**.
   - **Математическое ограничение `window_guard`:** при сохранении `scale = S` минимальное ненулевое окно равно `1 * 2^S` байт (при `S = 8` это 256 байт). Это заставляет сервер фрагментировать `ServerHello`/сертификат по 256 байт (подтверждено в лабораторном тесте), но не позволяет получить 2-байтовое окно без снижения `scale <= 1`.
5. **Оптимизация производительности (`cutoff=handshake`):**
   - После перехода в `DATA_TRANSFER` (когда оба Hello и начало данных подтверждены) вызывается нативный `instance_cutoff(ctx)`.
   - На оставшемся объёме трафика LuaJIT вообще не вызывается, а `winws2` пропускает пакеты по быстрому C-пути.
6. **Ограничение памяти и очистка состояний:**
   - Ссылки на `desync`, `dis` и `payload` никогда не сохраняются.
   - При подтверждении обоих `FIN`, получении `RST` или превышении `idle_timeout` (`pos.dt - last_dt > idle_timeout`) внутренние таблицы обнуляются, а в `track.rxdesync` записывается маркер `false`, что позволяет GC немедленно освободить память.
   - При бездействии соединения запись conntrack дополнительно удаляется самим движком Zapret2 (`--ctrack-timeouts`).
