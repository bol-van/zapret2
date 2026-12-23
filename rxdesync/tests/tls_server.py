"""Controlled local TLS 1.2 / TLS 1.3 server for RXDESYNC lab testing on Windows.

Features:
- Generates temporary self-signed certificate via OpenSSL.
- Serves deterministic data blocks for byte-exact integrity verification.
- Reads Windows Winsock TCP_INFO_v0 (RTT, BytesRetrans, RcvWin, SndWnd) via WSAIoctl.
- Supports concurrent clients, long-lived keep-alive streams, RST, and software DPI window model.
"""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

BLOCK_SIZE = 65536
BLOCK_PATTERN = hashlib.sha256(b"rxdesync-lab-block-v0.1.0-alpha").digest() * (BLOCK_SIZE // 32)

# Windows SIO_TCP_INFO (Winsock2)
SIO_TCP_INFO = 0xD8000027


class TCP_INFO_v0(ctypes.Structure):
    _fields_ = [
        ("State", ctypes.c_uint32),
        ("Mss", ctypes.c_uint32),
        ("ConnectionTimeMs", ctypes.c_uint64),
        ("TimestampsEnabled", ctypes.c_ubyte),
        ("RttUs", ctypes.c_uint32),
        ("MinRttUs", ctypes.c_uint32),
        ("BytesInFlight", ctypes.c_uint32),
        ("Cwnd", ctypes.c_uint32),
        ("SndWnd", ctypes.c_uint32),
        ("RcvWnd", ctypes.c_uint32),
        ("RcvBuf", ctypes.c_uint32),
        ("BytesOut", ctypes.c_uint64),
        ("BytesIn", ctypes.c_uint64),
        ("BytesReordered", ctypes.c_uint32),
        ("BytesRetrans", ctypes.c_uint32),
        ("FastRetrans", ctypes.c_uint32),
        ("DupAcksIn", ctypes.c_uint32),
        ("TimeoutEpisodes", ctypes.c_uint32),
        ("SynRetrans", ctypes.c_ubyte),
    ]


def get_tcp_info(sock):
    """Query Winsock TCP_INFO_v0 on Windows; returns dict or None if unavailable."""
    if os.name != "nt":
        return None
    try:
        ws2_32 = ctypes.WinDLL("ws2_32")
        ioctl = ws2_32.WSAIoctl
        ioctl.argtypes = [
            ctypes.c_size_t, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
            ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p, ctypes.c_void_p,
        ]
        ver = ctypes.c_uint32(0)
        info = TCP_INFO_v0()
        bytes_returned = ctypes.c_uint32(0)
        res = ioctl(
            sock.fileno(),
            SIO_TCP_INFO,
            ctypes.byref(ver),
            ctypes.sizeof(ver),
            ctypes.byref(info),
            ctypes.sizeof(info),
            ctypes.byref(bytes_returned),
            None,
            None,
        )
        if res != 0:
            return None
        return {
            "mss": info.Mss,
            "rtt_us": info.RttUs,
            "min_rtt_us": info.MinRttUs,
            "cwnd": info.Cwnd,
            "snd_wnd": info.SndWnd,
            "rcv_wnd": info.RcvWnd,
            "bytes_out": info.BytesOut,
            "bytes_in": info.BytesIn,
            "bytes_retransmitted": info.BytesRetrans,
            "dup_acks_in": info.DupAcksIn,
            "timeout_episodes": info.TimeoutEpisodes,
        }
    except Exception:
        return None


def find_openssl(explicit=None):
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    env_path = shutil.which("openssl")
    if env_path:
        candidates.append(Path(env_path))
    candidates.extend([
        Path(r"C:\Program Files\Git\usr\bin\openssl.exe"),
        Path(r"C:\Program Files\Git\mingw64\bin\openssl.exe"),
    ])
    for c in candidates:
        if c and c.is_file():
            return str(c.resolve())
    raise FileNotFoundError("OpenSSL executable not found. Pass --openssl <path>.")


def create_self_signed_cert(openssl_bin, out_dir):
    out_dir = Path(out_dir)
    cert = out_dir / "rxdesync_lab_cert.pem"
    key = out_dir / "rxdesync_lab_key.pem"
    cmd = [
        openssl_bin, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key), "-out", str(cert),
        "-days", "1", "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1",
    ]
    proc = subprocess.run(
        cmd, capture_output=True, text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if proc.returncode != 0:
        raise RuntimeError(f"OpenSSL failed ({proc.returncode}): {proc.stderr}")
    return cert, key


def make_tls_contexts(tls_version, cert_path, key_path):
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = tls_version
    server_ctx.maximum_version = tls_version
    server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.minimum_version = tls_version
    client_ctx.maximum_version = tls_version
    client_ctx.load_verify_locations(cafile=str(cert_path))
    return server_ctx, client_ctx


def dpi_window_model_check(server_reply_prefix: bytes, advertised_win: int, window_scale: int) -> dict:
    """Software model of a window-bounded TLS ServerHello inspector (Oct 2026 hypothesis).

    Models an inspection rule that looks for the 3-byte TLS record signature 0x16 0x03 0x03
    within the client's effective advertised receive window: eff_win = advertised_win * (2 ** window_scale).
    """
    eff_win = advertised_win * (2 ** window_scale)
    visible = server_reply_prefix[:eff_win]
    sig = b"\x16\x03\x03"
    matched = sig in visible
    return {
        "advertised_win": advertised_win,
        "window_scale": window_scale,
        "effective_window_bytes": eff_win,
        "visible_bytes": len(visible),
        "visible_hex": visible[:16].hex(),
        "tls_sig_matched": matched,
    }


def handle_client(conn, server_ctx, default_blocks, rst_after_handshake=False, hold_seconds=0.0):
    tcp_info = None
    try:
        conn.settimeout(15)
        with server_ctx.wrap_socket(conn, server_side=True) as tls:
            if rst_after_handshake:
                # Force abrupt TCP RST via SO_LINGER(1, 0)
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("HH", 1, 0))
                return {"action": "rst_sent"}

            # Simple wire protocol:
            # Client sends 1-byte command + 4-byte uint32 block count:
            #   b'G' + <N blocks> -> server streams N * 64 KiB blocks, then waits for b'K'
            #   b'H' + <N blocks> -> server streams N blocks with pauses (long-lived connection)
            hdr = tls.recv(5)
            if len(hdr) < 5:
                return {"error": "short_header"}
            cmd = hdr[0:1]
            blocks = struct.unpack("!I", hdr[1:5])[0]
            if blocks == 0:
                blocks = default_blocks

            for i in range(blocks):
                tls.sendall(BLOCK_PATTERN)
                if cmd == b"H" and hold_seconds > 0 and i < blocks - 1:
                    time.sleep(hold_seconds / max(1, blocks - 1))

            ack = tls.recv(1)
            tcp_info = get_tcp_info(tls)
            try:
                tls.unwrap()
            except Exception:
                pass
            return {
                "tls_version": tls.version(),
                "blocks_sent": blocks,
                "bytes_sent": blocks * BLOCK_SIZE,
                "client_ack": ack == b"K",
                "tcp_info": tcp_info,
            }
    except Exception as exc:
        return {"error": str(exc), "tcp_info": tcp_info}
    finally:
        try:
            conn.close()
        except Exception:
            pass


def run_server_loop(host, port, tls_version_str, openssl_bin, default_blocks, max_conns=0):
    tls_ver = ssl.TLSVersion.TLSv1_2 if tls_version_str == "1.2" else ssl.TLSVersion.TLSv1_3
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with tempfile.TemporaryDirectory(prefix="rxdesync-srv-") as tmp:
        cert, key = create_self_signed_cert(openssl_bin, tmp)
        server_ctx, _ = make_tls_contexts(tls_ver, cert, key)
        with socket.socket(family, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((host, port))
            srv.listen(64)
            bound_port = srv.getsockname()[1]
            info = {
                "status": "listening",
                "host": host,
                "port": bound_port,
                "tls": tls_version_str,
                "cert": str(cert),
            }
            print(json.dumps(info), flush=True)
            handled = 0
            while max_conns == 0 or handled < max_conns:
                try:
                    conn, _ = srv.accept()
                except KeyboardInterrupt:
                    break
                handled += 1
                t = threading.Thread(
                    target=handle_client,
                    args=(conn, server_ctx, default_blocks),
                    daemon=True,
                )
                t.start()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18443)
    parser.add_argument("--tls", choices=("1.2", "1.3"), default="1.3")
    parser.add_argument("--blocks", type=int, default=16, help="Default 64 KiB blocks per request")
    parser.add_argument("--max-conns", type=int, default=0, help="0 = serve until interrupted")
    parser.add_argument("--openssl", default=None)
    parser.add_argument("--dpi-model-demo", action="store_true",
                        help="Run software DPI window-bounded TLS signature simulation and exit")
    args = parser.parse_args()

    if args.dpi_model_demo:
        # Simulated TLS 1.3 ServerHello record header: 16 03 03 00 7a ...
        sample_sh = bytes.fromhex("160303007a020000760303") + b"\x00" * 116
        cases = [
            ("wssize_1_0", 1, 0),          # eff_win = 1 B
            ("wssize_1_1", 1, 1),          # eff_win = 2 B
            ("wssize_1_2", 1, 2),          # eff_win = 4 B
            ("window_guard_scale8", 1, 8), # preserved OS scale=8, th_win=1 -> eff_win = 256 B
            ("normal_os_scale8", 256, 8),  # eff_win = 65536 B
        ]
        results = {}
        for name, win, scale in cases:
            results[name] = dpi_window_model_check(sample_sh, win, scale)
        print(json.dumps({"dpi_window_model": results}, indent=2))
        return

    openssl_bin = find_openssl(args.openssl)
    run_server_loop(args.host, args.port, args.tls, openssl_bin, args.blocks, args.max_conns)


if __name__ == "__main__":
    main()
