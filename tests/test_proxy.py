"""Tests for the SOCKS5 proxy (loopback only, no external network)."""

from __future__ import annotations

import socket
import struct
import threading
import time

import pytest

from telepy.adapters.wireguard.userspace.proxy import Socks5Server, _recvn

SHORT = 2.0  # seconds; keep timeouts short so nothing hangs


def _greet_and_connect(client: socket.socket, host_bytes: bytes, atyp: int, port: int) -> bytes:
    """Perform the no-auth greeting + a CONNECT and return the request reply."""
    # greeting: ver=5, nmethods=1, method=0 (no-auth)
    client.sendall(b"\x05\x01\x00")
    method = _recvn(client, 2)
    assert method == b"\x05\x00"
    # request: ver=5, cmd=1 (CONNECT), rsv=0, atyp, addr, port
    req = b"\x05\x01\x00" + bytes([atyp]) + host_bytes + struct.pack(">H", port)
    client.sendall(req)
    return _recvn(client, 10)


@pytest.fixture
def fake_tunnel():
    """A ``dial`` returning one end of a socketpair; yields (dial, peer_holder).

    ``peer_holder`` is a list that receives the *other* end of each pair so the
    test can read/write what the proxy relays. All sockets are closed at teardown.
    """
    pairs: list[socket.socket] = []
    peers: list[socket.socket] = []

    def dial(host: str, port: int):
        a, b = socket.socketpair()
        a.settimeout(SHORT)
        b.settimeout(SHORT)
        pairs.append(a)
        peers.append(b)
        return a  # the proxy's "remote" end

    yield dial, peers
    for s in (*pairs, *peers):
        try:
            s.close()
        except Exception:
            pass


def _start_server(dial) -> Socks5Server:
    server = Socks5Server(dial, bind="127.0.0.1", port=0)
    port = server.start()
    assert port == server.port
    assert port != 0
    return server


def _connect_client(server: Socks5Server) -> socket.socket:
    c = socket.create_connection(("127.0.0.1", server.port), timeout=SHORT)
    c.settimeout(SHORT)
    return c


def test_connect_ipv4_success_and_bidirectional_relay(fake_tunnel):
    dial, peers = fake_tunnel
    server = _start_server(dial)
    client = None
    try:
        client = _connect_client(server)
        reply = _greet_and_connect(client, socket.inet_aton("10.0.0.5"), 0x01, 1234)
        # success: ver=5, rep=0, rsv=0, atyp=1, then BND addr/port
        assert reply[:4] == b"\x05\x00\x00\x01"
        assert len(reply) == 10

        # the proxy dialed exactly once; grab the tunnel's far end
        assert len(peers) == 1
        peer = peers[0]

        # client -> tunnel
        client.sendall(b"hello-tunnel")
        assert _recvn(peer, len(b"hello-tunnel")) == b"hello-tunnel"

        # tunnel -> client
        peer.sendall(b"hello-client")
        assert _recvn(client, len(b"hello-client")) == b"hello-client"
    finally:
        if client is not None:
            client.close()
        server.stop()


def test_wrong_socks_version_is_rejected(fake_tunnel):
    dial, _peers = fake_tunnel
    server = _start_server(dial)
    client = None
    try:
        client = _connect_client(server)
        # greeting with bogus version 0x04
        client.sendall(b"\x04\x01\x00")
        # server should close without sending a method selection. Depending on
        # the platform this surfaces as a clean EOF (b"") or a connection reset.
        try:
            data = client.recv(16)
        except (ConnectionResetError, ConnectionAbortedError):
            data = b""
        assert data == b""  # peer closed, no method selection sent
    finally:
        if client is not None:
            client.close()
        server.stop()


def test_unsupported_address_type_returns_0x08(fake_tunnel):
    dial, _peers = fake_tunnel
    server = _start_server(dial)
    client = None
    try:
        client = _connect_client(server)
        client.sendall(b"\x05\x01\x00")
        assert _recvn(client, 2) == b"\x05\x00"
        # request with an invalid atyp (0x09)
        client.sendall(b"\x05\x01\x00\x09" + b"\x00\x00\x00\x00" + struct.pack(">H", 80))
        # The server rejects before reading the trailing addr/port bytes, so on
        # Windows the close-with-unread-data surfaces as an RST and the reply may
        # be lost; both the explicit 0x08 reply and a reset mean "rejected".
        try:
            reply = _recvn(client, 10)
        except (ConnectionResetError, ConnectionAbortedError):
            reply = b""
        assert reply == b"" or reply[:2] == b"\x05\x08"  # address type not supported
    finally:
        if client is not None:
            client.close()
        server.stop()


def test_dial_oserror_returns_host_unreachable_0x04():
    def dial(host: str, port: int):
        raise OSError("no route to host")

    server = Socks5Server(dial, bind="127.0.0.1", port=0)
    server.start()
    client = None
    try:
        client = _connect_client(server)
        reply = _greet_and_connect(client, socket.inet_aton("10.0.0.5"), 0x01, 1234)
        assert reply[:2] == b"\x05\x04"  # host unreachable
    finally:
        if client is not None:
            client.close()
        server.stop()


def test_unsupported_command_returns_0x07(fake_tunnel):
    dial, _peers = fake_tunnel
    server = _start_server(dial)
    client = None
    try:
        client = _connect_client(server)
        client.sendall(b"\x05\x01\x00")
        assert _recvn(client, 2) == b"\x05\x00"
        # cmd=0x02 (BIND), not CONNECT
        req = b"\x05\x02\x00\x01" + socket.inet_aton("10.0.0.5") + struct.pack(">H", 80)
        client.sendall(req)
        reply = _recvn(client, 10)
        assert reply[:2] == b"\x05\x07"  # command not supported
    finally:
        if client is not None:
            client.close()
        server.stop()


def test_recvn_returns_empty_on_early_close():
    a, b = socket.socketpair()
    try:
        a.settimeout(SHORT)
        # close the writing side before sending the requested 4 bytes
        b.close()
        assert _recvn(a, 4) == b""
    finally:
        a.close()
        try:
            b.close()
        except Exception:
            pass


def test_recvn_reads_exact_across_chunks():
    a, b = socket.socketpair()
    try:
        a.settimeout(SHORT)

        def feed():
            b.sendall(b"ab")
            time.sleep(0.05)
            b.sendall(b"cd")

        t = threading.Thread(target=feed, daemon=True)
        t.start()
        assert _recvn(a, 4) == b"abcd"
        t.join(SHORT)
    finally:
        a.close()
        b.close()
