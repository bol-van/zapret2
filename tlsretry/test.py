"""Exercise the inetd interface with a loopback server and no firewall rules."""
import contextlib
import os
import select
import socket
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path


def vec(b):
    return len(b).to_bytes(2, "big") + b


def hello(host=b"video.example.org", extra=b"", tail=b""):
    sni = b"\0\0" + vec(vec(b"\0" + vec(host)))
    body = b"\x03\x03" + bytes(32) + b"\0" + vec(b"\x13\x01") + b"\x01\0" + vec(sni + extra)
    return b"\x16\x03\x01" + vec(b"\x01" + len(body).to_bytes(3, "big") + body + tail)


def readn(sock, count):
    data = bytearray()
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            raise EOFError("unexpected EOF")
        data.extend(part)
    return bytes(data)


class TestRetry(unittest.TestCase):
    def setUp(self):
        self.server = socket.socket()
        self.addCleanup(self.server.close)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(8)
        self.server.settimeout(4)

    @contextlib.contextmanager
    def run_proxy(self, policy="policy.lua"):
        port = str(self.server.getsockname()[1])
        client, accepted = socket.socketpair()
        with client, accepted:
            client.settimeout(5)
            with subprocess.Popen(["./tlsretry", policy, "127.0.0.1", port],
                                  stdin=accepted, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.PIPE) as p:
                accepted.close()
                try:
                    yield client
                    client.close()
                    rc = p.wait(timeout=4)
                    self.assertEqual((rc, p.stderr.read()), (0, b""))
                finally:
                    if p.poll() is None:
                        p.kill()

    def accept(self):
        conn, _ = self.server.accept()
        conn.settimeout(4)
        return conn

    def test_silent_then_reply(self):
        prefix = hello(b"R1.ViDeO.Example.org")
        with self.run_proxy() as client:
            client.sendall(prefix[:2])
            client.sendall(prefix[2:] + b"following record")
            with self.accept() as first:
                self.assertEqual(readn(first, len(prefix)), prefix)
                self.assertEqual(first.recv(1), b"")
            with self.accept() as second:
                self.assertEqual(readn(second, len(prefix)), prefix)
                self.assertFalse(select.select([second], [], [], 0.02)[0])
                second.sendall(b"ok")
                self.assertEqual(readn(client, 2), b"ok")
                self.assertEqual(readn(second, 16), b"following record")

    def test_first_byte_commits(self):
        with self.run_proxy() as client:
            client.sendall(hello())
            with self.accept() as server:
                readn(server, len(hello()))
                server.sendall(b"\x15")
                self.assertEqual(client.recv(1), b"\x15")
                self.assertFalse(select.select([self.server], [], [], 0.65)[0])
                client.shutdown(socket.SHUT_WR)
                self.assertEqual(server.recv(1), b"")
                payload = os.urandom(65536)
                server.sendall(payload)
                self.assertEqual(readn(client, len(payload)), payload)

    def test_bounded_attempts(self):
        with self.run_proxy() as client:
            client.sendall(hello() + b"after")
            for _ in range(2):
                with self.accept() as conn:
                    self.assertEqual(readn(conn, len(hello())), hello())
                    self.assertEqual(conn.recv(1), b"")
            with self.accept() as conn:
                self.assertEqual(readn(conn, len(hello()) + 5), hello() + b"after")
                conn.sendall(b"done")
                self.assertEqual(readn(client, 4), b"done")

    def test_passthrough(self):
        for prefix, policy in [
            (hello(b"notvideo.example.org"), "policy.lua"),
            (hello(extra=b"\0\x2a\0\0"), "policy.lua"),
            (hello(extra=b"\xfe\x0d\0\0"), "policy.lua"),
            (hello(extra=b"\0\0\0\0"), "policy.lua"),
            (hello(tail=b"\x08\0\0\0"), "policy.lua"),
            (hello(extra=b"\x00"), "policy.lua"),
            (b"\x16\x03\x01" + vec(hello()[5:26]), "policy.lua"),
            (b"other stream", "policy.lua"),
            (hello(), "missing-policy.lua"),
        ]:
            with self.subTest(prefix=prefix, policy=policy), self.run_proxy(policy) as client:
                data = prefix + b"next"
                client.sendall(data)
                with self.accept() as conn:
                    self.assertEqual(readn(conn, len(data)), data)
                    conn.sendall(b"x")
                    self.assertEqual(client.recv(1), b"x")
                    self.assertFalse(select.select([self.server], [], [], 0)[0])

    def test_invalid_schedules_do_not_retry(self):
        for result in ("{0}", "{100.5}", "{1/0}", "{100, false}", "{3000, 3000, 3000, 3000}",
                       "{100,100,100,100,100,100,100,100}", "error('bad policy')"):
            with self.subTest(result=result), tempfile.TemporaryDirectory() as d:
                policy = Path(d, "invalid.lua")
                policy.write_text("return function() return " + result + " end")
                with self.run_proxy(str(policy)) as client:
                    data = hello() + b"following record"
                    client.sendall(data)
                    with self.accept() as server:
                        self.assertEqual(readn(server, len(data)), data)
                        server.sendall(b"ok")
                        self.assertEqual(readn(client, 2), b"ok")
                    self.assertFalse(select.select([self.server], [], [], 0)[0])

    def test_remote_eof_commits(self):
        with self.run_proxy() as client:
            client.sendall(hello())
            with self.accept() as server:
                self.assertEqual(readn(server, len(hello())), hello())
                server.shutdown(socket.SHUT_WR)
                self.assertEqual(client.recv(1), b"")
                client.sendall(b"end")
                self.assertEqual(readn(server, 3), b"end")
                self.assertFalse(select.select([self.server], [], [], 0)[0])

    def test_real_tls(self):
        # Both endpoints perform a normal, certificate-verified TLS exchange.
        with tempfile.TemporaryDirectory() as d:
            key, cert = str(Path(d, "pk.pem")), str(Path(d, "cert.pem"))
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                            "-nodes", "-days", "1", "-subj", "/CN=video.example.org",
                            "-addext", "subjectAltName=DNS:video.example.org",
                            "-keyout", key, "-out", cert], check=True, capture_output=True)
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.load_cert_chain(cert, key)
            client = ssl.create_default_context(cafile=cert)
            with self.run_proxy() as sock, client.wrap_socket(
                sock, server_hostname="video.example.org", do_handshake_on_connect=False
            ) as tls:
                tls.setblocking(False)
                with self.assertRaises(ssl.SSLWantReadError):
                    tls.do_handshake()
                with self.accept() as silent:
                    header = readn(silent, 5)
                    readn(silent, int.from_bytes(header[3:], "big"))
                    self.assertEqual(silent.recv(1), b"")
                with self.accept() as conn, server.wrap_socket(
                    conn, server_side=True, do_handshake_on_connect=False
                ) as peer:
                    peer.setblocking(False)
                    pending = [peer, tls]
                    for _ in range(100):
                        for side in pending[:]:
                            try:
                                side.do_handshake()
                                pending.remove(side)
                            except ssl.SSLWantReadError:
                                pass
                        if not pending:
                            break
                        select.select(pending, [], [], 0.05)
                    self.assertFalse(pending)
                    tls.settimeout(2)
                    peer.settimeout(2)
                    tls.sendall(b"hello")
                    self.assertEqual(readn(peer, 5), b"hello")
                    peer.sendall(b"response")
                    self.assertEqual(readn(tls, 8), b"response")


if __name__ == "__main__":
    unittest.main(verbosity=2)
