"""Isolated real-world probe for rxdesync (window_guard vs zwp_split vs direct) against Google/YouTube endpoints.

Safety:
  Uses --wf-raw filtered STRICTLY to a single ephemeral local source port of this script
  (`tcp and ((tcp.SrcPort == <P> and tcp.DstPort == 443) or (tcp.SrcPort == 443 and tcp.DstPort == <P>))`),
  so NO other system or browser traffic is intercepted.
"""

import argparse
import json
from pathlib import Path
import socket
import ssl
import tempfile
import time

import benchmark as bench

ROOT = Path(__file__).resolve().parents[1]


def pick_free_local_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("0.0.0.0", 0))
        return s.getsockname()[1]


def single_conn_filter(local_port, dst_ip, dst_port=443):
    return (
        f"tcp and ip and ("
        f"(ip.DstAddr == {dst_ip} and tcp.SrcPort == {local_port} and tcp.DstPort == {dst_port}) or "
        f"(ip.SrcAddr == {dst_ip} and tcp.SrcPort == {dst_port} and tcp.DstPort == {local_port}))"
    )


def probe_one(executable, tmp_dir, host, sni, mode, timeout=6.0):
    dst_ip = socket.gethostbyname(host)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    if mode == "direct":
        t0 = time.perf_counter()
        try:
            with socket.create_connection((dst_ip, 443), timeout=timeout) as raw:
                t_tcp = (time.perf_counter() - t0) * 1000.0
                with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                    t_tls = (time.perf_counter() - t0) * 1000.0
                    tls.sendall(f"HEAD / HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n".encode())
                    resp = tls.recv(128)
                    status_line = resp.splitlines()[0].decode("latin1", errors="replace") if resp else ""
                    return {
                        "mode": mode, "host": host, "ip": dst_ip, "sni": sni,
                        "status": "OK", "tls_version": tls.version(),
                        "tcp_ms": round(t_tcp, 1), "tls_ms": round(t_tls, 1),
                        "http_status": status_line,
                    }
        except Exception as exc:
            return {
                "mode": mode, "host": host, "ip": dst_ip, "sni": sni,
                "status": "FAIL", "error": f"{type(exc).__name__}: {exc}",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            }

    local_port = pick_free_local_port()
    rxdesync_lua = (ROOT / "lua" / "rxdesync.lua").resolve()
    log_path = tmp_dir / f"probe_{dst_ip}_{mode}.log"
    if mode == "window_guard":
        desync_arg = "rxdesync:mode=window_guard:guard_win=1:guard_pkts=2:cutoff=handshake:debug=1"
    elif mode == "zwp_split":
        desync_arg = "rxdesync:mode=zwp_split:guard_win=2:guard_pkts=2:zwp_wait_ms=600:cutoff=handshake:debug=1"
    else:
        raise ValueError(mode)

    cmd = [
        str(executable),
        f"--wf-raw={single_conn_filter(local_port, dst_ip, 443)}",
        "--filter-tcp=443", "--in-range=a", "--out-range=a",
        f"--lua-init=@{rxdesync_lua.as_posix()}",
        f'--lua-init=print("{bench.READY}"); io.stdout:flush()',
        f"--lua-desync={desync_arg}",
    ]
    proc, stream = bench.start_winws2(executable, cmd, log_path)
    try:
        bench.wait_log(proc, log_path, bench.READY)
    except RuntimeError as exc:
        bench.stop_winws2(proc, stream)
        if "3221225794" in str(exc):
            time.sleep(0.5)
            proc, stream = bench.start_winws2(executable, cmd, log_path)
            bench.wait_log(proc, log_path, bench.READY)
        else:
            raise
    result = {"mode": mode, "host": host, "ip": dst_ip, "sni": sni, "local_port": local_port}
    try:
        t0 = time.perf_counter()
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw.settimeout(timeout)
        try:
            raw.bind(("0.0.0.0", local_port))
            raw.connect((dst_ip, 443))
            t_tcp = (time.perf_counter() - t0) * 1000.0
            with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                t_tls = (time.perf_counter() - t0) * 1000.0
                tls.sendall(f"HEAD / HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n".encode())
                resp = tls.recv(128)
                status_line = resp.splitlines()[0].decode("latin1", errors="replace") if resp else ""
                result.update({
                    "status": "OK", "tls_version": tls.version(),
                    "tcp_ms": round(t_tcp, 1), "tls_ms": round(t_tls, 1),
                    "http_status": status_line,
                })
        except Exception as exc:
            result.update({
                "status": "FAIL", "error": f"{type(exc).__name__}: {exc}",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            })
        finally:
            try:
                raw.close()
            except Exception:
                pass
        time.sleep(0.1)
    finally:
        bench.stop_winws2(proc, stream)

    if log_path.exists():
        ev = [l for l in log_path.read_text(encoding="utf-8", errors="replace").splitlines()
              if l.startswith("rxdesync flow=")]
        result["events"] = ev
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--winws2", required=True, type=Path)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    executable = args.winws2.resolve(strict=True)
    bench.ensure_no_existing_windivert()

    targets = [
        ("www.youtube.com", "www.youtube.com"),
        ("i.ytimg.com", "i.ytimg.com"),
        ("74.125.110.70", "rr1---sn-i5heen7s.googlevideo.com"),
    ]
    modes = ["direct", "window_guard", "zwp_split"]
    results = []
    try:
        with tempfile.TemporaryDirectory(prefix="rxdesync-yt-probe-") as tmp:
            tmp_dir = Path(tmp)
            for host, sni in targets:
                for mode in modes:
                    results.append(probe_one(executable, tmp_dir, host, sni, mode))
    finally:
        bench.cleanup_windivert(executable)

    text = json.dumps({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"), "probes": results},
                      indent=2, ensure_ascii=False)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
