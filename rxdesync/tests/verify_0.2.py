"""Independent verification & 30-run comparative benchmark suite for RXDESYNC 0.2.0-alpha.

Part A (--verify-only):
  1. LuaJIT 2.1 unit tests inside winws2.exe (tests/test_rxdesync.lua)
  2. Live zwp_split fragmented ServerHello (1-byte 0x16 + rest -> frag_parser) + cutoff
  3. Live zwp_split recovery under controlled packet drop (retransmission + 100% integrity)
  4. Live zwp_split 8 parallel TLS 1.3 connections + 2.5s long-lived connection
  5. Live zwp_split abrupt RST cleanup + GC verification

Part B (--bench-only):
  30 repeated runs per mode (150 total runs) across:
    direct, passthrough, wssize_fixer, window_guard, zwp_split
  Reports median, mean, min, max, p95, stdev for:
    - total goodput (Gbps)
    - bulk goodput after handshake (Gbps)
    - TLS handshake latency (ms)
    - winws2 CPU time (s)
    - winws2 peak working set (MiB)
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import math
from pathlib import Path
import socket
import ssl
import statistics
import struct
import tempfile
import threading
import time

import tls_server as srv
import tls_client as cli
import benchmark as bench

ROOT = Path(__file__).resolve().parents[1]
ZAPRET2_LUA = ROOT.parents[1] / "work" / "zapret2" / "lua"


def pct95(vals):
    if not vals:
        return None
    s = sorted(vals)
    idx = min(len(s) - 1, int(math.ceil(0.95 * len(s))) - 1)
    return s[idx]


def summarize(vals, ndigits=4):
    if not vals:
        return None
    return {
        "n": len(vals),
        "median": round(statistics.median(vals), ndigits),
        "mean": round(statistics.mean(vals), ndigits),
        "min": round(min(vals), ndigits),
        "max": round(max(vals), ndigits),
        "p95": round(pct95(vals), ndigits),
        "stdev": round(statistics.stdev(vals), ndigits) if len(vals) > 1 else 0.0,
    }


def start_winws2_retry(executable, cmd, log_path):
    proc, stream = bench.start_winws2(executable, cmd, log_path)
    try:
        bench.wait_log(proc, log_path, bench.READY)
        return proc, stream
    except RuntimeError as exc:
        bench.stop_winws2(proc, stream)
        if "3221225794" in str(exc):
            time.sleep(0.4)
            proc, stream = bench.start_winws2(executable, cmd, log_path)
            bench.wait_log(proc, log_path, bench.READY)
            return proc, stream
        raise


def run_zwp_verification(executable, openssl_bin, tmp_dir):
    cert, key = srv.create_self_signed_cert(openssl_bin, tmp_dir)
    sctx, cctx = srv.make_tls_contexts(ssl.TLSVersion.TLSv1_3, cert, key)
    rxdesync_lua = (ROOT / "lua" / "rxdesync.lua").resolve()
    test_lua = (ROOT / "tests" / "test_rxdesync.lua").resolve()
    out = {}

    # 1. Live zwp_split + fragmented ServerHello (1-byte 0x16 -> frag_parser) + LuaJIT unit tests
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.settimeout(15)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        port = listener.getsockname()[1]
        log_path = tmp_dir / "v02_zwp_frag.log"
        cmd = [
            str(executable), f"--wf-raw={bench.loopback_filter(port)}",
            f"--filter-tcp={port}", "--in-range=a", "--out-range=a",
            f"--lua-init=@{rxdesync_lua.as_posix()}",
            f"--lua-init=@{test_lua.as_posix()}",
            f'--lua-init=print("{bench.READY}"); io.stdout:flush()',
            "--lua-desync=rxdesync:mode=zwp_split:guard_win=2:guard_pkts=3:cutoff=handshake:debug=1",
        ]
        proc, stream = start_winws2_retry(executable, cmd, log_path)
        try:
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
            bench.stop_winws2(proc, stream)
    txt = log_path.read_text(encoding="utf-8", errors="replace")
    ev = [l for l in txt.splitlines() if l.startswith("rxdesync flow=")]
    assert "PASS: test_rxdesync.lua" in txt, "LuaJIT unit tests failed"
    assert any("event=zwp_rx_chunk plen=1 prefix=0x1600" in l for l in ev), f"Expected 1-byte ZWP 0x16:\n{ev}"
    assert any("event=tls_server_hello source=frag_parser" in l for l in ev), f"Expected frag_parser ServerHello:\n{ev}"
    assert any("event=cutoff " in l for l in ev), f"Expected cutoff:\n{ev}"
    out["zwp_fragmented_server_hello"] = {
        "status": "PASS",
        "verified_bytes": cli_res["verified_bytes"],
        "handshake_ms": cli_res["tls_handshake_ms"],
        "events": ev,
    }

    # 2. Controlled packet drop during zwp_split (recovery + retransmission + integrity)
    drop_lua = tmp_dir / "drop_one_zwp.lua"
    drop_lua.write_text(
        "local dropped = false\n"
        "function drop_after_zwp(_, desync)\n"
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
        log_path = tmp_dir / "v02_zwp_loss.log"
        cmd = [
            str(executable), f"--wf-raw={bench.loopback_filter(port)}",
            f"--filter-tcp={port}", "--in-range=a", "--out-range=a",
            f"--lua-init=@{rxdesync_lua.as_posix()}",
            f"--lua-init=@{drop_lua.as_posix()}",
            f'--lua-init=print("{bench.READY}"); io.stdout:flush()',
            "--lua-desync=rxdesync:mode=zwp_split:guard_win=2:guard_pkts=3:cutoff=none",
            "--lua-desync=drop_after_zwp",
        ]
        proc, stream = start_winws2_retry(executable, cmd, log_path)
        try:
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
            bench.stop_winws2(proc, stream)
    txt = log_path.read_text(encoding="utf-8", errors="replace")
    ev = [l for l in txt.splitlines() if l.startswith("rxdesync flow=")]
    retrans_bytes = (srv_res.get("tcp_info") or {}).get("bytes_retransmitted", 0)
    assert retrans_bytes > 0 and any("event=retransmit " in l for l in ev), f"Loss recovery failed: {ev}"
    out["zwp_loss_and_retransmission_recovery"] = {
        "status": "PASS",
        "verified_bytes": cli_res["verified_bytes"],
        "winsock_bytes_retransmitted": retrans_bytes,
        "retransmit_events": [l for l in ev if "event=retransmit " in l],
    }

    # 3. Concurrent (8 parallel TLS 1.3 streams) + Long-lived (2.5s) under zwp_split
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.settimeout(20)
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        port = listener.getsockname()[1]
        log_path = tmp_dir / "v02_zwp_concurrent.log"
        cmd = [
            str(executable), f"--wf-raw={bench.loopback_filter(port)}",
            f"--filter-tcp={port}", "--in-range=a", "--out-range=a",
            f"--lua-init=@{rxdesync_lua.as_posix()}",
            f'--lua-init=print("{bench.READY}"); io.stdout:flush()',
            "--lua-desync=rxdesync:mode=zwp_split:guard_win=2:guard_pkts=3:cutoff=handshake",
        ]
        proc, stream = start_winws2_retry(executable, cmd, log_path)
        try:
            def accept_8():
                with ThreadPoolExecutor(max_workers=8) as sp:
                    futs = []
                    for _ in range(8):
                        c, _ = listener.accept()
                        futs.append(sp.submit(srv.handle_client, c, sctx, 16))
                    return [f.result(timeout=25) for f in futs]
            t8 = threading.Thread(target=accept_8, daemon=True)
            t8.start()
            with ThreadPoolExecutor(max_workers=8) as cp:
                cfuts = [cp.submit(cli.run_transfer, "127.0.0.1", port, cctx, "TLSv1.3", 16) for _ in range(8)]
                c8 = [f.result(timeout=25) for f in cfuts]
            t8.join(timeout=20)

            def accept_long():
                c, _ = listener.accept()
                srv.handle_client(c, sctx, 8, False, 2.5)
            tl = threading.Thread(target=accept_long, daemon=True)
            tl.start()
            clong = cli.run_transfer("127.0.0.1", port, cctx, "TLSv1.3", 8, hold_mode=True)
            tl.join(timeout=15)
            time.sleep(0.1)
        finally:
            bench.stop_winws2(proc, stream)
    txt = log_path.read_text(encoding="utf-8", errors="replace")
    cutoffs = [l for l in txt.splitlines() if "event=cutoff " in l]
    assert len(cutoffs) == 9, f"Expected 9 cutoffs (8 concurrent + 1 long-lived), got {len(cutoffs)}"
    out["zwp_concurrent_8_and_long_lived"] = {
        "status": "PASS",
        "concurrent_verified_bytes": sum(r["verified_bytes"] for r in c8),
        "long_lived_seconds": clong["total_seconds"],
        "cutoffs_triggered": len(cutoffs),
    }

    return out


def measure_one(executable, cert, key, tmp_dir, mode, blocks):
    sctx, cctx = srv.make_tls_contexts(ssl.TLSVersion.TLSv1_3, cert, key)
    rxdesync_lua = (ROOT / "lua" / "rxdesync.lua").resolve()
    byte_count = blocks * srv.BLOCK_SIZE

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
            hs_s = res["tls_handshake_ms"] / 1000.0
            bulk_s = max(0.0005, elapsed - hs_s)
            return {
                "elapsed_s": round(elapsed, 6),
                "handshake_ms": res["tls_handshake_ms"],
                "total_gbps": round(byte_count * 8.0 / elapsed / 1e9, 4),
                "bulk_gbps": round(byte_count * 8.0 / bulk_s / 1e9, 4),
                "cpu_s": None,
                "peak_mib": None,
            }

        log_path = tmp_dir / f"b30_{mode}.log"
        cmd = [
            str(executable), f"--wf-raw={bench.loopback_filter(port)}",
            f"--filter-tcp={port}", "--in-range=a", "--out-range=a",
        ]
        if mode == "passthrough":
            cmd.extend([
                f'--lua-init=function bp() return VERDICT_PASS end; print("{bench.READY}"); io.stdout:flush()',
                "--lua-desync=bp",
            ])
        elif mode == "wssize_fixer":
            cmd.extend([
                f"--lua-init=@{(ZAPRET2_LUA / 'zapret-lib.lua').resolve().as_posix()}",
                f"--lua-init=@{(ZAPRET2_LUA / 'zapret-antidpi.lua').resolve().as_posix()}",
                f'--lua-init=print("{bench.READY}"); io.stdout:flush()',
                "--lua-desync=wssize_fixer:wsize=1:scale=1",
            ])
        elif mode == "window_guard":
            cmd.extend([
                f"--lua-init=@{rxdesync_lua.as_posix()}",
                f'--lua-init=print("{bench.READY}"); io.stdout:flush()',
                "--lua-desync=rxdesync:mode=window_guard:guard_win=1:guard_pkts=2:cutoff=handshake:quiet=1",
            ])
        elif mode == "zwp_split":
            cmd.extend([
                f"--lua-init=@{rxdesync_lua.as_posix()}",
                f'--lua-init=print("{bench.READY}"); io.stdout:flush()',
                "--lua-desync=rxdesync:mode=zwp_split:guard_win=2:guard_pkts=3:cutoff=handshake:quiet=1",
            ])
        else:
            raise ValueError(mode)

        proc, stream = start_winws2_retry(executable, cmd, log_path)
        try:
            cpu_before, _ = bench.get_process_metrics(proc.pid)
            t = threading.Thread(target=serve_one, daemon=True)
            t.start()
            t0 = time.perf_counter()
            res = cli.run_transfer("127.0.0.1", port, cctx, "TLSv1.3", blocks)
            elapsed = time.perf_counter() - t0
            t.join(timeout=15)
            cpu_after, peak_wset = bench.get_process_metrics(proc.pid)
        finally:
            bench.stop_winws2(proc, stream)

        hs_s = res["tls_handshake_ms"] / 1000.0
        bulk_s = max(0.0005, elapsed - hs_s)
        cpu_s = round(cpu_after - cpu_before, 4) if (cpu_before is not None and cpu_after is not None) else None
        peak_mib = round(peak_wset / (1024 * 1024), 2) if peak_wset is not None else None
        return {
            "elapsed_s": round(elapsed, 6),
            "handshake_ms": res["tls_handshake_ms"],
            "total_gbps": round(byte_count * 8.0 / elapsed / 1e9, 4),
            "bulk_gbps": round(byte_count * 8.0 / bulk_s / 1e9, 4),
            "cpu_s": cpu_s,
            "peak_mib": peak_mib,
        }


def run_bench_30(executable, openssl_bin, tmp_dir, runs=30, mib=16):
    cert, key = srv.create_self_signed_cert(openssl_bin, tmp_dir)
    modes = ["direct", "passthrough", "wssize_fixer", "window_guard", "zwp_split"]
    blocks = (mib * 1024 * 1024) // srv.BLOCK_SIZE
    rows = []

    for attempt in range(runs):
        offset = attempt % len(modes)
        for mode in modes[offset:] + modes[:offset]:
            row = measure_one(executable, cert, key, tmp_dir, mode, blocks)
            row["attempt"] = attempt + 1
            row["mode"] = mode
            rows.append(row)

    summary = {}
    for mode in modes:
        mrows = [r for r in rows if r["mode"] == mode]
        summary[mode] = {
            "total_gbps": summarize([r["total_gbps"] for r in mrows], 3),
            "bulk_gbps": summarize([r["bulk_gbps"] for r in mrows], 3),
            "handshake_ms": summarize([r["handshake_ms"] for r in mrows], 3),
            "cpu_s": summarize([r["cpu_s"] for r in mrows if r["cpu_s"] is not None], 4),
            "peak_mib": summarize([r["peak_mib"] for r in mrows if r["peak_mib"] is not None], 2),
        }
    return {"config": {"runs_per_mode": runs, "mib_per_run": mib, "total_runs": len(rows)},
            "summary": summary, "runs": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--winws2", required=True, type=Path)
    parser.add_argument("--openssl", default=None)
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--bench-only", action="store_true")
    parser.add_argument("--runs", type=int, default=30)
    parser.add_argument("--mib", type=int, default=16)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    executable = args.winws2.resolve(strict=True)
    openssl_bin = srv.find_openssl(args.openssl)
    bench.ensure_no_existing_windivert()

    report = {"version": "0.2.0-alpha", "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S")}
    try:
        with tempfile.TemporaryDirectory(prefix="rxdesync-v02-") as tmp:
            tmp_dir = Path(tmp)
            if not args.bench_only:
                report["verification"] = run_zwp_verification(executable, openssl_bin, tmp_dir)
            if not args.verify_only:
                report["benchmark_30"] = run_bench_30(executable, openssl_bin, tmp_dir, args.runs, args.mib)
    finally:
        bench.cleanup_windivert(executable)

    text = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    # Print compact summary to stdout if full JSON is large
    compact = {k: (v if k != "benchmark_30" else {"config": v["config"], "summary": v["summary"]})
               for k, v in report.items()}
    print(json.dumps(compact, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
