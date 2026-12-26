"""Controlled local TLS 1.2 / TLS 1.3 client for RXDESYNC lab testing on Windows."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import ssl
import struct
import time

import tls_server as lab


def run_transfer(host, port, client_ctx, expected_version, blocks=16, hold_mode=False, timeout=15.0):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    t0 = time.perf_counter()
    with socket.socket(family, socket.SOCK_STREAM) as raw:
        raw.settimeout(timeout)
        raw.connect((host, port))
        t_tcp = time.perf_counter()
        with client_ctx.wrap_socket(raw, server_hostname="localhost") as tls:
            t_tls = time.perf_counter()
            ver = tls.version()
            if expected_version and ver != expected_version:
                raise AssertionError(f"Expected {expected_version}, got {ver}")
            cmd = b"H" if hold_mode else b"G"
            tls.sendall(cmd + struct.pack("!I", blocks))
            verified = 0
            with tls.makefile("rb") as reader:
                for _ in range(blocks):
                    chunk = reader.read(lab.BLOCK_SIZE)
                    if chunk != lab.BLOCK_PATTERN:
                        raise AssertionError(
                            f"Data corruption at offset {verified}: got {len(chunk)} bytes"
                        )
                    verified += len(chunk)
            tls.sendall(b"K")
            tcp_info = lab.get_tcp_info(tls)
            try:
                with tls.unwrap():
                    pass
            except Exception:
                pass
    t_end = time.perf_counter()
    elapsed = t_end - t0
    return {
        "tls_version": ver,
        "verified_bytes": verified,
        "tcp_connect_ms": round((t_tcp - t0) * 1000.0, 3),
        "tls_handshake_ms": round((t_tls - t_tcp) * 1000.0, 3),
        "total_seconds": round(elapsed, 6),
        "goodput_mbps": round(verified * 8.0 / elapsed / 1e6, 2),
        "client_tcp_info": tcp_info,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18443)
    parser.add_argument("--cert", required=True, type=Path)
    parser.add_argument("--tls", choices=("1.2", "1.3"), default="1.3")
    parser.add_argument("--blocks", type=int, default=16)
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--hold", action="store_true")
    args = parser.parse_args()

    tls_ver = ssl.TLSVersion.TLSv1_2 if args.tls == "1.2" else ssl.TLSVersion.TLSv1_3
    expected = "TLSv1.2" if args.tls == "1.2" else "TLSv1.3"
    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.minimum_version = tls_ver
    client_ctx.maximum_version = tls_ver
    client_ctx.load_verify_locations(cafile=str(args.cert))

    if args.concurrency <= 1:
        res = run_transfer(args.host, args.port, client_ctx, expected, args.blocks, args.hold)
        print(json.dumps(res, indent=2))
    else:
        with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
            futs = [
                pool.submit(run_transfer, args.host, args.port, client_ctx, expected, args.blocks, args.hold)
                for _ in range(args.concurrency)
            ]
            results = [f.result() for f in futs]
        print(json.dumps({"concurrency": args.concurrency, "results": results}, indent=2))


if __name__ == "__main__":
    main()
