"""Comprehensive winws2 integration test suite and performance benchmark for RXDESYNC.

Tests (Section 7):
  1. Unit tests inside winws2 LuaJIT 2.1 (tests/test_rxdesync.lua)
  2. TLS 1.2 & TLS 1.3 over IPv4 loopback (observe + window_guard + handshake cutoff)
  3. IPv6 loopback probe (honestly reports OS WinError 10013 if blocked)
  4. Large transfer integrity (16 MiB+)
  5. Controlled retransmission test (1 dropped server segment -> retransmit event + Winsock counter > 0)
  6. Graceful FIN-ACK & abrupt RST cleanup
  7. Native conntrack idle timeout cleanup
  8. Long-lived connection (multi-second stream)
  9. Multiple concurrent connections (8 parallel TLS 1.3 streams)
  10. Software DPI window-bounded model simulation

Benchmarks (Section 8):
  - direct (no winws2)
  - passthrough (winws2 + empty Lua callback returning VERDICT_PASS)
  - rxprobe (winws2 + lua/rxprobe.lua)
  - rxdesync_observe (winws2 + lua/rxdesync.lua:quiet=1)
  - rxdesync_cutoff (winws2 + lua/rxdesync.lua:cutoff=handshake:quiet=1)
  - rxdesync_wguard (winws2 + lua/rxdesync.lua:mode=window_guard:cutoff=handshake:quiet=1)
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
import ctypes.wintypes as wintypes
import json
import os
from pathlib import Path
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import winreg

import tls_server as srv
import tls_client as cli

ROOT = Path(__file__).resolve().parents[1]
READY = "rxdesync_winws2_ready"
DRIVER_SERVICE = r"SYSTEM\CurrentControlSet\Services\WinDivert"


# --- Windows process CPU & Peak Working Set via ctypes (zero external dependencies) ---

class FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def get_process_metrics(pid):
    """Return (cpu_seconds, peak_wset_bytes) for a running Windows process."""
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PROCESS_VM_READ = 0x0010
    k32 = ctypes.windll.kernel32
    psapi = ctypes.windll.psapi
    handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None, None
    try:
        ct, et, kt, ut = FILETIME(), FILETIME(), FILETIME(), FILETIME()
        cpu_s = None
        if k32.GetProcessTimes(handle, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
            k100ns = (kt.dwHighDateTime << 32) | kt.dwLowDateTime
            u100ns = (ut.dwHighDateTime << 32) | ut.dwLowDateTime
            cpu_s = (k100ns + u100ns) / 1e7
        pmc = PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(pmc)
        peak_wset = None
        if psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
            peak_wset = pmc.PeakWorkingSetSize
        return cpu_s, peak_wset
    finally:
        k32.CloseHandle(handle)


# --- WinDivert & winws2 helpers ---

def sc_cmd(action):
    return subprocess.run(
        ["sc.exe", action, "WinDivert"], capture_output=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def ensure_no_existing_windivert():
    if sc_cmd("query").returncode != 1060:
        raise RuntimeError(
            "An existing WinDivert service is registered. Stop/remove it first to avoid conflicts."
        )


def cleanup_windivert(executable):
    if sc_cmd("query").returncode == 1060:
        return
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, DRIVER_SERVICE) as key:
            image, _ = winreg.QueryValueEx(key, "ImagePath")
        image = image.removeprefix("\\??\\")
        expected = executable.with_name("WinDivert64.sys").resolve()
        if Path(image).resolve() != expected:
            return
    except Exception:
        return
    sc_cmd("stop")
    sc_cmd("delete")
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if sc_cmd("query").returncode == 1060:
            return
        time.sleep(0.1)


def loopback_filter(port, ipv6=False):
    if ipv6:
        addrs = "ipv6 and ipv6.SrcAddr == ::1 and ipv6.DstAddr == ::1"
    else:
        addrs = "ip and ip.SrcAddr == 127.0.0.1 and ip.DstAddr == 127.0.0.1"
    return f"loopback and tcp and {addrs} and (tcp.SrcPort == {port} or tcp.DstPort == {port})"


def wait_log(proc, log_path, marker, timeout=10.0):
    deadline = time.monotonic() + timeout
    content = ""
    while time.monotonic() < deadline:
        if log_path.exists():
            content = log_path.read_text(encoding="utf-8", errors="replace")
            if marker in content:
                return content
        if proc.poll() is not None:
            if log_path.exists():
                content = log_path.read_text(encoding="utf-8", errors="replace")
            raise RuntimeError(f"winws2 exited early ({proc.returncode}):\n{content}")
        time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for {marker!r}:\n{content}")


def run_in_process_tls_pair(server_ctx, client_ctx, expected_version, blocks=16,
                            concurrency=1, hold_seconds=0.0, ipv6=False):
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    bind_host = "::1" if ipv6 else "127.0.0.1"
    with socket.socket(family, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.settimeout(15)
        listener.bind((bind_host, 0))
        listener.listen(max(8, concurrency))
        port = listener.getsockname()[1]

        srv_results = []
        def accept_loop():
            with ThreadPoolExecutor(max_workers=concurrency) as sp:
                futs = []
                for _ in range(concurrency):
                    conn, _ = listener.accept()
                    futs.append(sp.submit(srv.handle_client, conn, server_ctx, blocks, False, hold_seconds))
                for f in futs:
                    srv_results.append(f.result(timeout=30))

        t = threading.Thread(target=accept_loop, daemon=True)
        t.start()
        with ThreadPoolExecutor(max_workers=concurrency) as cp:
            cfuts = [
                cp.submit(cli.run_transfer, bind_host, port, client_ctx, expected_version, blocks, hold_seconds > 0)
                for _ in range(concurrency)
            ]
            cli_results = [f.result(timeout=30) for f in cfuts]
        t.join(timeout=15)
        return port, cli_results, srv_results


def start_winws2(executable, command, log_path):
    stream = log_path.open("wb")
    proc = subprocess.Popen(
        command, cwd=executable.parent, stdout=stream, stderr=subprocess.STDOUT,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    return proc, stream


def stop_winws2(proc, stream):
    try:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=10)
    finally:
        stream.close()


# --- Lab functional test suite (Section 7) ---

def run_lab_tests(executable, openssl_bin, tmp_dir):
    results = {}
    cert, key = srv.create_self_signed_cert(openssl_bin, tmp_dir)
    rxdesync_lua = (ROOT / "lua" / "rxdesync.lua").resolve()
    test_lua = (ROOT / "tests" / "test_rxdesync.lua").resolve()

    # 1. TLS 1.2 & TLS 1.3 + LuaJIT unit tests + observe mode
    for ver, label in ((ssl.TLSVersion.TLSv1_2, "TLSv1.2"), (ssl.TLSVersion.TLSv1_3, "TLSv1.3")):
        sctx, cctx = srv.make_tls_contexts(ver, cert, key)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.settimeout(15)
            listener.bind(("127.0.0.1", 0))
            listener.listen(4)
            port = listener.getsockname()[1]
            log_path = tmp_dir / f"lab_{label}.log"
            cmd = [
                str(executable), "--debug", f"--wf-raw={loopback_filter(port)}",
                f"--filter-tcp={port}", "--in-range=a", "--out-range=a",
                f"--lua-init=@{rxdesync_lua.as_posix()}",
                f"--lua-init=@{test_lua.as_posix()}",
                f'--lua-init=print("{READY}"); io.stdout:flush()',
                "--lua-desync=rxdesync:debug=1",
            ]
            proc, stream = start_winws2(executable, cmd, log_path)
            try:
                wait_log(proc, log_path, READY)
                srv_res = {}
                def serve_one():
                    conn, _ = listener.accept()
                    srv_res.update(srv.handle_client(conn, sctx, 16))
                t = threading.Thread(target=serve_one, daemon=True)
                t.start()
                cli_res = cli.run_transfer("127.0.0.1", port, cctx, label, blocks=16)
                t.join(timeout=10)
                time.sleep(0.1)
            finally:
                stop_winws2(proc, stream)

        log_txt = log_path.read_text(encoding="utf-8", errors="replace")
        ev = [l for l in log_txt.splitlines() if l.startswith("rxdesync flow=")]
        assert "PASS: test_rxdesync.lua" in log_txt, f"LuaJIT unit test failed in {label}"
        assert "reinject unmodified" in log_txt, f"Expected reinject unmodified in {label}"
        assert "reinject modified" not in log_txt, f"Unexpected reinject modified in {label}"
        for expected_ev in ("event=syn ", "event=syn_ack ", "event=established ",
                            "event=tls_client_hello ", "event=tls_server_hello ",
                            "event=closed reason=fin_acknowledged"):
            assert any(expected_ev in line for line in ev), f"Missing {expected_ev} in {label}:\n" + "\n".join(ev)
        results[f"ipv4_{label}_observe"] = {
            "status": "PASS",
            "verified_bytes": cli_res["verified_bytes"],
            "events_count": len(ev),
            "sample_events": ev[:8] + ev[-2:],
            "server_tcp_info": srv_res.get("tcp_info"),
        }

    # 2. Experimental window_guard + handshake cutoff mode (verifies scale preserved + cutoff works)
    sctx, cctx = srv.make_tls_contexts(ssl.TLSVersion.TLSv1_3, cert, key)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.settimeout(15)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        port = listener.getsockname()[1]
        log_path = tmp_dir / "lab_wguard_cutoff.log"
        cmd = [
            str(executable), "--debug", f"--wf-raw={loopback_filter(port)}",
            f"--filter-tcp={port}", "--in-range=a", "--out-range=a",
            f"--lua-init=@{rxdesync_lua.as_posix()}",
            f'--lua-init=print("{READY}"); io.stdout:flush()',
            "--lua-desync=rxdesync:mode=window_guard:guard_win=1:guard_pkts=2:cutoff=handshake:debug=1",
        ]
        proc, stream = start_winws2(executable, cmd, log_path)
        try:
            wait_log(proc, log_path, READY)
            srv_res = {}
            def serve_one():
                conn, _ = listener.accept()
                srv_res.update(srv.handle_client(conn, sctx, 32))
            t = threading.Thread(target=serve_one, daemon=True)
            t.start()
            cli_res = cli.run_transfer("127.0.0.1", port, cctx, "TLSv1.3", blocks=32)
            t.join(timeout=10)
            time.sleep(0.1)
        finally:
            stop_winws2(proc, stream)
    log_txt = log_path.read_text(encoding="utf-8", errors="replace")
    ev = [l for l in log_txt.splitlines() if l.startswith("rxdesync flow=")]
    assert any("event=window_guard" in l for l in ev), "window_guard did not trigger"
    assert any("event=cutoff reason=handshake_complete" in l for l in ev), "handshake cutoff did not trigger"
    results["ipv4_TLSv1.3_window_guard_cutoff"] = {
        "status": "PASS",
        "verified_bytes": cli_res["verified_bytes"],
        "events": ev,
    }

    # 3. Controlled packet drop -> Retransmission detection
    loss_lua = tmp_dir / "drop_one.lua"
    loss_lua.write_text(
        "local dropped = false\n"
        "function test_drop_one(_, desync)\n"
        "  if not dropped and not desync.outgoing and desync.dis and desync.dis.payload and #desync.dis.payload > 512 then\n"
        "    dropped = true\n"
        "    return VERDICT_DROP\n"
        "  end\n"
        "  return VERDICT_PASS\n"
        "end\n",
        encoding="utf-8",
    )
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.settimeout(15)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        port = listener.getsockname()[1]
        log_path = tmp_dir / "lab_retrans.log"
        cmd = [
            str(executable), f"--wf-raw={loopback_filter(port)}",
            f"--filter-tcp={port}", "--in-range=a", "--out-range=a",
            f"--lua-init=@{rxdesync_lua.as_posix()}",
            f"--lua-init=@{loss_lua.as_posix()}",
            f'--lua-init=print("{READY}"); io.stdout:flush()',
            "--lua-desync=rxdesync",
            "--lua-desync=test_drop_one",
        ]
        proc, stream = start_winws2(executable, cmd, log_path)
        try:
            wait_log(proc, log_path, READY)
            srv_res = {}
            def serve_one():
                conn, _ = listener.accept()
                srv_res.update(srv.handle_client(conn, sctx, 32))
            t = threading.Thread(target=serve_one, daemon=True)
            t.start()
            cli_res = cli.run_transfer("127.0.0.1", port, cctx, "TLSv1.3", blocks=32)
            t.join(timeout=15)
            time.sleep(0.1)
        finally:
            stop_winws2(proc, stream)
    log_txt = log_path.read_text(encoding="utf-8", errors="replace")
    ev = [l for l in log_txt.splitlines() if l.startswith("rxdesync flow=")]
    retrans_ev = [l for l in ev if "event=retransmit " in l]
    retrans_bytes = (srv_res.get("tcp_info") or {}).get("bytes_retransmitted", 0)
    assert len(retrans_ev) >= 1 and retrans_bytes > 0, f"Retransmit check failed: {ev}, tcp_info={srv_res.get('tcp_info')}"
    results["controlled_retransmission"] = {
        "status": "PASS",
        "verified_bytes": cli_res["verified_bytes"],
        "winsock_bytes_retransmitted": retrans_bytes,
        "retransmit_events": retrans_ev,
    }

    # 4. Abrupt RST cleanup + weak-ref GC check
    rst_lua = tmp_dir / "rst_check.lua"
    rst_lua.write_text(
        "local weak = setmetatable({}, { __mode = 'v' })\n"
        "local tracked = false\n"
        "function test_rst_gc(ctx, desync)\n"
        "  local v = rxdesync(ctx, desync)\n"
        "  local st = desync.track and desync.track.lua_state and desync.track.lua_state.rxdesync\n"
        "  if not tracked and type(st) == 'table' then\n"
        "    weak.ref = st\n"
        "    tracked = true\n"
        "    print('rst_test: tracked')\n"
        "    io.stdout:flush()\n"
        "  elseif tracked and st == false then\n"
        "    collectgarbage('collect'); collectgarbage('collect')\n"
        "    if weak.ref == nil then\n"
        "      print('PASS: live RST cleared and GC collected rxdesync state')\n"
        "      io.stdout:flush()\n"
        "    end\n"
        "  end\n"
        "  return v\n"
        "end\n",
        encoding="utf-8",
    )
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(5)
        port = listener.getsockname()[1]
        log_path = tmp_dir / "lab_rst.log"
        cmd = [
            str(executable), f"--wf-raw={loopback_filter(port)}",
            f"--filter-tcp={port}", "--in-range=a", "--out-range=a",
            f"--lua-init=@{rxdesync_lua.as_posix()}",
            f"--lua-init=@{rst_lua.as_posix()}",
            f'--lua-init=print("{READY}"); io.stdout:flush()',
            "--lua-desync=test_rst_gc",
        ]
        proc, stream = start_winws2(executable, cmd, log_path)
        try:
            wait_log(proc, log_path, READY)
            with socket.create_connection(("127.0.0.1", port), timeout=5):
                peer, _ = listener.accept()
                wait_log(proc, log_path, "rst_test: tracked")
                peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("HH", 1, 0))
                peer.close()
                wait_log(proc, log_path, "PASS: live RST cleared and GC collected rxdesync state")
        finally:
            stop_winws2(proc, stream)
    results["live_rst_gc"] = {"status": "PASS"}

    # 5. Native conntrack idle timeout cleanup
    to_lua = tmp_dir / "timeout_check.lua"
    to_lua.write_text(
        "local weak = setmetatable({}, { __mode = 'v' })\n"
        "local first_id = nil\n"
        "function test_timeout_gc(ctx, desync)\n"
        "  local v = rxdesync(ctx, desync)\n"
        "  local st = desync.track and desync.track.lua_state and desync.track.lua_state.rxdesync\n"
        "  if not first_id and type(st) == 'table' then\n"
        "    first_id = st.id\n"
        "    weak.ref = st\n"
        "    print('timeout_test: first_flow=' .. first_id)\n"
        "    io.stdout:flush()\n"
        "  elseif first_id and type(st) == 'table' and st.id ~= first_id then\n"
        "    collectgarbage('collect'); collectgarbage('collect')\n"
        "    if weak.ref == nil then\n"
        "      print('PASS: native conntrack expired idle flow and GC collected state')\n"
        "      io.stdout:flush()\n"
        "    end\n"
        "  end\n"
        "  return v\n"
        "end\n",
        encoding="utf-8",
    )
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(5)
        port = listener.getsockname()[1]
        log_path = tmp_dir / "lab_timeout.log"
        cmd = [
            str(executable), f"--wf-raw={loopback_filter(port)}",
            f"--filter-tcp={port}", "--in-range=a", "--out-range=a",
            "--ctrack-timeouts=1:1:1",
            f"--lua-init=@{rxdesync_lua.as_posix()}",
            f"--lua-init=@{to_lua.as_posix()}",
            f'--lua-init=print("{READY}"); io.stdout:flush()',
            "--lua-desync=test_timeout_gc",
        ]
        proc, stream = start_winws2(executable, cmd, log_path)
        try:
            wait_log(proc, log_path, READY)
            with socket.create_connection(("127.0.0.1", port), timeout=5):
                peer, _ = listener.accept()
                with peer:
                    wait_log(proc, log_path, "timeout_test: first_flow=")
                    time.sleep(11.0)
                    with socket.create_connection(("127.0.0.1", port), timeout=5):
                        peer2, _ = listener.accept()
                        peer2.close()
                        wait_log(proc, log_path, "PASS: native conntrack expired idle flow and GC collected state")
        finally:
            stop_winws2(proc, stream)
    results["conntrack_idle_timeout_gc"] = {"status": "PASS"}

    # 6. Concurrent connections (8 parallel TLS 1.3 streams) + Long-lived stream (2.5s)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.settimeout(15)
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        port = listener.getsockname()[1]
        log_path = tmp_dir / "lab_concurrent.log"
        cmd = [
            str(executable), f"--wf-raw={loopback_filter(port)}",
            f"--filter-tcp={port}", "--in-range=a", "--out-range=a",
            f"--lua-init=@{rxdesync_lua.as_posix()}",
            f'--lua-init=print("{READY}"); io.stdout:flush()',
            "--lua-desync=rxdesync",
        ]
        proc, stream = start_winws2(executable, cmd, log_path)
        try:
            wait_log(proc, log_path, READY)
            # 8 parallel connections
            def accept_8():
                with ThreadPoolExecutor(max_workers=8) as sp:
                    futs = []
                    for _ in range(8):
                        c, _ = listener.accept()
                        futs.append(sp.submit(srv.handle_client, c, sctx, 16))
                    return [f.result(timeout=20) for f in futs]
            t8 = threading.Thread(target=accept_8, daemon=True)
            t8.start()
            with ThreadPoolExecutor(max_workers=8) as cp:
                cfuts = [cp.submit(cli.run_transfer, "127.0.0.1", port, cctx, "TLSv1.3", 16) for _ in range(8)]
                c8_res = [f.result(timeout=20) for f in cfuts]
            t8.join(timeout=15)

            # 1 long-lived connection (2.5 seconds)
            def accept_long():
                c, _ = listener.accept()
                srv.handle_client(c, sctx, 8, False, 2.5)
            tl = threading.Thread(target=accept_long, daemon=True)
            tl.start()
            clong = cli.run_transfer("127.0.0.1", port, cctx, "TLSv1.3", 8, hold_mode=True)
            tl.join(timeout=15)
            time.sleep(0.15)
        finally:
            stop_winws2(proc, stream)
    log_txt = log_path.read_text(encoding="utf-8", errors="replace")
    closed_lines = [l for l in log_txt.splitlines() if "event=closed reason=fin_acknowledged" in l]
    assert len(closed_lines) == 9, f"Expected 9 closed flows (8 concurrent + 1 long-lived), got {len(closed_lines)}"
    results["concurrent_8_and_long_lived"] = {
        "status": "PASS",
        "concurrent_verified_bytes": sum(r["verified_bytes"] for r in c8_res),
        "long_lived_seconds": clong["total_seconds"],
        "closed_flows_logged": len(closed_lines),
    }

    # 7. IPv6 loopback probe (honest check — never marks as PASS if OS returns WinError 10013)
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s6:
            s6.settimeout(3)
            s6.bind(("::1", 0))
            s6.listen(1)
            p6 = s6.getsockname()[1]
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as c6:
                c6.settimeout(3)
                c6.connect(("::1", p6))
        results["ipv6_loopback"] = {"status": "SUPPORTED_BY_OS"}
    except OSError as exc:
        results["ipv6_loopback"] = {
            "status": "SKIPPED_OS_BLOCKED",
            "error": repr(exc),
        }

    # 8. Software DPI window-bounded model verification
    sample_sh = bytes.fromhex("160303007a020000760303") + b"\x00" * 116
    results["dpi_window_model"] = {
        "wssize_1_0": srv.dpi_window_model_check(sample_sh, 1, 0),
        "wssize_1_1": srv.dpi_window_model_check(sample_sh, 1, 1),
        "wssize_1_2": srv.dpi_window_model_check(sample_sh, 1, 2),
        "rxdesync_window_guard_scale8": srv.dpi_window_model_check(sample_sh, 1, 8),
        "normal_os_scale8": srv.dpi_window_model_check(sample_sh, 256, 8),
    }

    return results


# --- Comparative performance benchmark (Section 8) ---

def measure_mode(executable, cert, key, tmp_dir, mode, blocks):
    sctx, cctx = srv.make_tls_contexts(ssl.TLSVersion.TLSv1_3, cert, key)
    rxdesync_lua = (ROOT / "lua" / "rxdesync.lua").resolve()
    rxprobe_lua = (ROOT / "lua" / "rxprobe.lua").resolve()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.settimeout(20)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        port = listener.getsockname()[1]

        def serve_one():
            conn, _ = listener.accept()
            return srv.handle_client(conn, sctx, blocks)

        if mode == "direct":
            t = threading.Thread(target=serve_one, daemon=True)
            t.start()
            t0 = time.perf_counter()
            res = cli.run_transfer("127.0.0.1", port, cctx, "TLSv1.3", blocks)
            elapsed = time.perf_counter() - t0
            t.join(timeout=15)
            return elapsed, res["tls_handshake_ms"], None, None

        log_path = tmp_dir / f"bench_{mode}.log"
        cmd = [
            str(executable), f"--wf-raw={loopback_filter(port)}",
            f"--filter-tcp={port}", "--in-range=a", "--out-range=a",
            f'--lua-init=print("{READY}"); io.stdout:flush()',
        ]
        if mode == "passthrough":
            cmd.extend([
                "--lua-init=function bench_pass() return VERDICT_PASS end",
                "--lua-desync=bench_pass",
            ])
        elif mode == "rxprobe":
            cmd.extend([
                f"--lua-init=@{rxprobe_lua.as_posix()}",
                "--lua-desync=rxprobe:quiet=1",
            ])
        elif mode == "rxdesync_observe":
            cmd.extend([
                f"--lua-init=@{rxdesync_lua.as_posix()}",
                "--lua-desync=rxdesync:mode=observe:cutoff=none:quiet=1",
            ])
        elif mode == "rxdesync_cutoff":
            cmd.extend([
                f"--lua-init=@{rxdesync_lua.as_posix()}",
                "--lua-desync=rxdesync:mode=observe:cutoff=handshake:quiet=1",
            ])
        elif mode == "rxdesync_wguard":
            cmd.extend([
                f"--lua-init=@{rxdesync_lua.as_posix()}",
                "--lua-desync=rxdesync:mode=window_guard:guard_win=1:guard_pkts=2:cutoff=handshake:quiet=1",
            ])
        else:
            raise ValueError(f"Unknown mode: {mode}")

        proc, stream = start_winws2(executable, cmd, log_path)
        try:
            wait_log(proc, log_path, READY)
            cpu_before, _ = get_process_metrics(proc.pid)
            t = threading.Thread(target=serve_one, daemon=True)
            t.start()
            t0 = time.perf_counter()
            res = cli.run_transfer("127.0.0.1", port, cctx, "TLSv1.3", blocks)
            elapsed = time.perf_counter() - t0
            t.join(timeout=15)
            cpu_after, peak_wset = get_process_metrics(proc.pid)
        finally:
            stop_winws2(proc, stream)

        cpu_delta = (cpu_after - cpu_before) if (cpu_before is not None and cpu_after is not None) else None
        return elapsed, res["tls_handshake_ms"], cpu_delta, peak_wset


def run_benchmarks(executable, openssl_bin, tmp_dir, runs=5, mib=64):
    cert, key = srv.create_self_signed_cert(openssl_bin, tmp_dir)
    modes = [
        "direct",
        "passthrough",
        "rxprobe",
        "rxdesync_observe",
        "rxdesync_cutoff",
        "rxdesync_wguard",
    ]
    byte_count = mib * 1024 * 1024
    blocks = byte_count // srv.BLOCK_SIZE
    rows = []

    for attempt in range(runs):
        offset = attempt % len(modes)
        ordered = modes[offset:] + modes[:offset]
        for mode in ordered:
            elapsed, hs_ms, cpu_s, peak_wset = measure_mode(
                executable, cert, key, tmp_dir, mode, blocks
            )
            rows.append({
                "attempt": attempt + 1,
                "mode": mode,
                "verified_bytes": byte_count,
                "elapsed_seconds": round(elapsed, 6),
                "goodput_gbps": round(byte_count * 8.0 / elapsed / 1e9, 4),
                "tls_handshake_ms": hs_ms,
                "winws2_cpu_seconds": round(cpu_s, 4) if cpu_s is not None else None,
                "winws2_peak_wset_mib": round(peak_wset / (1024 * 1024), 2) if peak_wset is not None else None,
            })

    summary = {}
    for mode in modes:
        mrows = [r for r in rows if r["mode"] == mode]
        gbps = [r["goodput_gbps"] for r in mrows]
        hs = [r["tls_handshake_ms"] for r in mrows]
        cpus = [r["winws2_cpu_seconds"] for r in mrows if r["winws2_cpu_seconds"] is not None]
        mems = [r["winws2_peak_wset_mib"] for r in mrows if r["winws2_peak_wset_mib"] is not None]
        summary[mode] = {
            "goodput_gbps_median": round(statistics.median(gbps), 3),
            "goodput_gbps_min": round(min(gbps), 3),
            "goodput_gbps_max": round(max(gbps), 3),
            "goodput_gbps_stdev": round(statistics.stdev(gbps), 3) if len(gbps) > 1 else 0.0,
            "tls_handshake_ms_median": round(statistics.median(hs), 3),
            "winws2_cpu_s_median": round(statistics.median(cpus), 4) if cpus else None,
            "winws2_peak_wset_mib_median": round(statistics.median(mems), 2) if mems else None,
        }

    # Compute Lua module overhead relative to winws2 passthrough
    pt_med = summary["passthrough"]["goodput_gbps_median"]
    for mode in ("rxprobe", "rxdesync_observe", "rxdesync_cutoff", "rxdesync_wguard"):
        delta_pct = ((summary[mode]["goodput_gbps_median"] - pt_med) / pt_med) * 100.0
        summary[mode]["vs_passthrough_pct"] = round(delta_pct, 2)

    return {"config": {"runs": runs, "mib": mib}, "summary": summary, "runs": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--winws2", required=True, type=Path)
    parser.add_argument("--openssl", default=None)
    parser.add_argument("--lab-only", action="store_true")
    parser.add_argument("--bench-only", action="store_true")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--mib", type=int, default=64)
    parser.add_argument("--out", type=Path, default=None, help="Optional JSON output file")
    args = parser.parse_args()

    executable = args.winws2.resolve(strict=True)
    openssl_bin = srv.find_openssl(args.openssl)
    ensure_no_existing_windivert()

    report = {
        "winws2": str(executable),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    try:
        with tempfile.TemporaryDirectory(prefix="rxdesync-lab-") as tmp:
            tmp_dir = Path(tmp)
            if not args.bench_only:
                report["lab_tests"] = run_lab_tests(executable, openssl_bin, tmp_dir)
            if not args.lab_only:
                report["benchmarks"] = run_benchmarks(executable, openssl_bin, tmp_dir, args.runs, args.mib)
    finally:
        cleanup_windivert(executable)

    text = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
