"""Tests for userspace TLS (TlsSocket) over a real loopback TLS server.

No external network: a self-signed cert is generated at runtime and a tiny TLS
echo server runs on a 127.0.0.1 background thread.
"""

from __future__ import annotations

import datetime
import socket
import ssl
import tempfile
import threading
from pathlib import Path

import pytest

from telepy.adapters.wireguard.userspace.tls import TlsSocket

SHORT = 3.0  # seconds


def _make_self_signed(dirpath: Path) -> tuple[Path, Path]:
    """Generate a throwaway self-signed cert + key; return (cert_path, key_path)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    cert_path = dirpath / "cert.pem"
    key_path = dirpath / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class _EchoTlsServer:
    """A loopback TLS server: accepts one client, runs ``handler(tls_conn)``."""

    def __init__(self, cert: Path, key: Path, handler) -> None:
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
        self._handler = handler
        self._lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._lsock.bind(("127.0.0.1", 0))
        self._lsock.listen(1)
        self.port = self._lsock.getsockname()[1]
        self.error: BaseException | None = None
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        try:
            self._lsock.settimeout(SHORT)
            raw, _ = self._lsock.accept()
            raw.settimeout(SHORT)
            try:
                tls = self._ctx.wrap_socket(raw, server_side=True)
            except OSError as exc:
                self.error = exc
                raw.close()
                return
            try:
                self._handler(tls)
            finally:
                try:
                    tls.close()
                except Exception:
                    pass
        except BaseException as exc:  # surface to the test thread
            self.error = exc

    def stop(self) -> None:
        try:
            self._lsock.close()
        except Exception:
            pass
        self._thread.join(SHORT)


@pytest.fixture
def cert_pair():
    with tempfile.TemporaryDirectory() as d:
        yield _make_self_signed(Path(d))


def _client_inner(port: int) -> socket.socket:
    inner = socket.create_connection(("127.0.0.1", port), timeout=SHORT)
    inner.settimeout(SHORT)
    return inner


def test_handshake_send_and_echo_recv(cert_pair):
    cert, key = cert_pair

    def handler(tls: ssl.SSLSocket) -> None:
        data = tls.recv(1024)
        if data:
            tls.sendall(data)  # echo

    server = _EchoTlsServer(cert, key, handler)
    server.start()
    tls = None
    try:
        inner = _client_inner(server.port)
        tls = TlsSocket(inner, server_hostname="localhost", verify=False)
        sent = tls.send(b"ping-over-tls")
        assert sent == len(b"ping-over-tls")
        got = tls.recv(1024)
        assert got == b"ping-over-tls"
    finally:
        if tls is not None:
            tls.close()
        server.stop()
        assert server.error is None


def test_clean_server_close_yields_empty_recv(cert_pair):
    cert, key = cert_pair

    def handler(tls: ssl.SSLSocket) -> None:
        # read the client's bytes, then close cleanly (TLS close-notify)
        tls.recv(1024)
        try:
            tls.unwrap()  # send close_notify
        except Exception:
            pass

    server = _EchoTlsServer(cert, key, handler)
    server.start()
    tls = None
    try:
        inner = _client_inner(server.port)
        tls = TlsSocket(inner, server_hostname="localhost", verify=False)
        tls.send(b"bye")
        # server closes; recv must report clean EOF
        assert tls.recv(1024) == b""
    finally:
        if tls is not None:
            tls.close()
        server.stop()
        assert server.error is None


def test_multiple_sends_and_larger_payload(cert_pair):
    cert, key = cert_pair
    payload = b"x" * 20000

    def handler(tls: ssl.SSLSocket) -> None:
        remaining = len(payload)
        chunks = []
        while remaining > 0:
            data = tls.recv(65536)
            if not data:
                break
            chunks.append(data)
            remaining -= len(data)
        tls.sendall(b"".join(chunks))  # echo it all back

    server = _EchoTlsServer(cert, key, handler)
    server.start()
    tls = None
    try:
        inner = _client_inner(server.port)
        tls = TlsSocket(inner, server_hostname="localhost", verify=False)
        tls.send(payload)
        received = b""
        while len(received) < len(payload):
            chunk = tls.recv(65536)
            if not chunk:
                break
            received += chunk
        assert received == payload
    finally:
        if tls is not None:
            tls.close()
        server.stop()
        assert server.error is None


def test_handshake_raises_when_peer_closes_midhandshake():
    """If the transport closes before the handshake completes, raise OSError."""
    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(1)
    port = lsock.getsockname()[1]

    def slam() -> None:
        raw, _ = lsock.accept()
        raw.close()  # drop immediately, no TLS

    t = threading.Thread(target=slam, daemon=True)
    t.start()

    inner = None
    try:
        inner = _client_inner(port)
        with pytest.raises(OSError):
            TlsSocket(inner, server_hostname="localhost", verify=False)
    finally:
        if inner is not None:
            try:
                inner.close()
            except Exception:
                pass
        t.join(SHORT)
        lsock.close()
