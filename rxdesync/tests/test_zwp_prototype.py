"""Controlled local experiment comparing 4 architectures on winws2 v1.0.9 (IPv4 loopback, TLS 1.3):
  1. wssize_fixer (upstream Zapret2: scale=1 + per-packet th_win compensation)
  2. rxdesync window_guard + cutoff=handshake (scale=8 preserved, eff_win=256 B)
  3. rxdesync zwp_split + cutoff=handshake (scale=8 preserved, th_win=0 -> RFC 9293 ZWP 1-byte split)
  4. direct (baseline without winws2)
"""

import argparse
import json
from pathlib import Path
import socket
import ssl
import statistics
import tempfile
import threading
import time

import tls_server as srv
import tls_client as cli
import benchmark as bench

ROOT = Path(__file__).resolve().parents[1]
ZAPRET2_LUA = ROOT.parents[1] / "work" / "zapret2" / "lua"


def run_single(executable, cert, key, tmp_dir, mode, blocks, debug_log=False):
    sctx, cctx = srv.make_tls_contexts(ssl.TLSVersion.TLSv1_3, cert, key)
    rxdesync_lua = (ROOT / "lua" / "rxdesync.lua").resolve()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.settimeout(20)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        port = listener.getsockname()[1]

        srv_out = {}
        def serve_one():
            conn, _ = listener.accept()
            srv_out.update(srv.handle_client(conn, sctx, blocks))

        if mode == "direct":
            t = threading.Thread(target=serve_one, daemon=True)
            t.start()
            t0 = time.perf_counter()
            res = cli.run_transfer("127.0.0.1", port, cctx, "TLSv1.3", blocks)
            elapsed = time.perf_counter() - t0
            t.join(timeout=15)
            return {
                "elapsed_s": round(elapsed, 5),
                "goodput_gbps": round(blocks * srv.BLOCK_SIZE * 8 / elapsed / 1e9, 3),
                "handshake_ms": res["tls_handshake_ms"],
                "cpu_s": None,
                "peak_mib": None,
                "events": [],
            }

        log_path = tmp_dir / f"proto_{mode}.log"
        cmd = [
            str(executable), f"--wf-raw={bench.loopback_filter(port)}",
            f"--filter-tcp={port}", "--in-range=a", "--out-range=a",
        ]
        if mode == "wssize_fixer":
            cmd.extend([
                f"--lua-init=@{(ZAPRET2_LUA / 'zapret-lib.lua').resolve().as_posix()}",
                f"--lua-init=@{(ZAPRET2_LUA / 'zapret-antidpi.lua').resolve().as_posix()}",
                f'--lua-init=print("{bench.READY}"); io.stdout:flush()',
                "--lua-desync=wssize_fixer:wsize=1:scale=1",
            ])
        elif mode == "window_guard":
            dbg = ":debug=1" if debug_log else ":quiet=1"
            cmd.extend([
                f"--lua-init=@{rxdesync_lua.as_posix()}",
                f'--lua-init=print("{bench.READY}"); io.stdout:flush()',
                f"--lua-desync=rxdesync:mode=window_guard:guard_win=1:guard_pkts=2:cutoff=handshake{dbg}",
            ])
        elif mode == "zwp_split":
            dbg = ":debug=1" if debug_log else ":quiet=1"
            cmd.extend([
                f"--lua-init=@{rxdesync_lua.as_posix()}",
                f'--lua-init=print("{bench.READY}"); io.stdout:flush()',
                f"--lua-desync=rxdesync:mode=zwp_split:guard_win=2:guard_pkts=2:cutoff=handshake{dbg}",
            ])
        else:
            raise ValueError(mode)

        proc, stream = bench.start_winws2(executable, cmd, log_path)
        try:
            bench.wait_log(proc, log_path, bench.READY)
            cpu_before, _ = bench.get_process_metrics(proc.pid)
            t = threading.Thread(target=serve_one, daemon=True)
            t.start()
            t0 = time.perf_counter()
            res = cli.run_transfer("127.0.0.1", port, cctx, "TLSv1.3", blocks)
            elapsed = time.perf_counter() - t0
            t.join(timeout=15)
            cpu_after, peak_wset = bench.get_process_metrics(proc.pid)
            time.sleep(0.05)
        finally:
            bench.stop_winws2(proc, stream)

        ev = []
        if debug_log and log_path.exists():
            ev = [l for l in log_path.read_text(encoding="utf-8", errors="replace").splitlines()
                  if l.startswith("rxdesync flow=")]
        cpu_s = round(cpu_after - cpu_before, 4) if (cpu_before is not None and cpu_after is not None) else None
        peak_mib = round(peak_wset / (1024 * 1024), 2) if peak_wset is not None else None
        return {
            "elapsed_s": round(elapsed, 5),
            "goodput_gbps": round(blocks * srv.BLOCK_SIZE * 8 / elapsed / 1e9, 3),
            "handshake_ms": res["tls_handshake_ms"],
            "cpu_s": cpu_s,
            "peak_mib": peak_mib,
            "events": ev[:15],
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--winws2", required=True, type=Path)
    parser.add_argument("--openssl", default=None)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--mib", type=int, default=64)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    executable = args.winws2.resolve(strict=True)
    openssl_bin = srv.find_openssl(args.openssl)
    bench.ensure_no_existing_windivert()

    modes = ["direct", "wssize_fixer", "window_guard", "zwp_split"]
    blocks = (args.mib * 1024 * 1024) // srv.BLOCK_SIZE
    out = {"config": {"runs": args.runs, "mib": args.mib}, "trace": {}, "summary": {}, "runs": []}

    try:
        with tempfile.TemporaryDirectory(prefix="rxdesync-proto-") as tmp:
            tmp_dir = Path(tmp)
            cert, key = srv.create_self_signed_cert(openssl_bin, tmp_dir)
            # 1. Capture debug trace for window_guard and zwp_split (1 MiB)
            for m in ("window_guard", "zwp_split"):
                out["trace"][m] = run_single(executable, cert, key, tmp_dir, m, blocks=16, debug_log=True)

            # 2. Comparative benchmark (runs x mib)
            for i in range(args.runs):
                for m in modes:
                    r = run_single(executable, cert, key, tmp_dir, m, blocks=blocks, debug_log=False)
                    r["attempt"] = i + 1
                    r["mode"] = m
                    r.pop("events", None)
                    out["runs"].append(r)

            for m in modes:
                rows = [r for r in out["runs"] if r["mode"] == m]
                cpus = [r["cpu_s"] for r in rows if r["cpu_s"] is not None]
                mems = [r["peak_mib"] for r in rows if r["peak_mib"] is not None]
                out["summary"][m] = {
                    "goodput_gbps_median": round(statistics.median(r["goodput_gbps"] for r in rows), 3),
                    "handshake_ms_median": round(statistics.median(r["handshake_ms"] for r in rows), 3),
                    "cpu_s_median": round(statistics.median(cpus), 4) if cpus else None,
                    "peak_mib_median": round(statistics.median(mems), 2) if mems else None,
                }
    finally:
        bench.cleanup_windivert(executable)

    text = json.dumps(out, indent=2, ensure_ascii=False)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
