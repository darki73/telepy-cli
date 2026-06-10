"""SOCKS5 proxy over the userspace tunnel -- ``telepy proxy``.

Architectural role: a thin Mode B (no admin) front end that exposes the
userspace tunnel as a standard local SOCKS5 endpoint, so unmodified clients
(browsers, ``curl``, etc.) can reach the remote LAN without OS routing changes.

It listens on a local TCP port and, for each SOCKS5 CONNECT, dials the requested
host:port through the tunnel and relays bytes in both directions. Because it
forwards raw TCP, TLS (for example a console's HTTPS web UI / local API) stays
end-to-end between the client and the target server -- there is no TLS handling
here. Point a client at it, e.g. ``curl --socks5 127.0.0.1:1080 ...``.

Address types: IPv4 and IPv6 literals are dialed directly. Domain names are only
usable when they are themselves IP literals -- there is no DNS over the tunnel
yet, so callers must supply IP addresses.
"""

from __future__ import annotations

import socket
import struct
import threading
from collections.abc import Callable


def _pipe(a, b, closing: threading.Event) -> None:
    """Copy bytes from socket ``a`` to socket ``b`` until either side closes.

    On exit (EOF or error) it sets ``closing`` and closes both sockets, so the
    paired pipe running the reverse direction also unwinds.
    """
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        closing.set()
        for s in (a, b):
            try:
                s.close()
            except Exception:
                pass


class Socks5Server:
    """Minimal threaded SOCKS5 (no-auth, CONNECT-only) server over the tunnel.

    Each accepted client is handled on its own daemon thread, and each direction
    of an established connection runs on a ``_pipe`` thread. ``dial`` is the
    tunnel's connector (typically ``UserspaceSession.dial``); the server never
    touches the OS routing table.

    Lifecycle: ``start()`` binds, begins accepting, and returns the bound port;
    ``stop()`` signals shutdown and closes the listening socket. In-flight
    connections are daemon threads and unwind on their own.
    """

    def __init__(self, dial: Callable[[str, int], object], bind: str = "127.0.0.1", port: int = 1080) -> None:
        self._dial = dial
        self.bind = bind
        self.port = port
        self._srv: socket.socket | None = None
        self._stop = threading.Event()

    def start(self) -> int:
        """Bind, start accepting on a daemon thread, and return the bound port.

        If ``port`` was 0 the OS-assigned port is resolved and stored on
        ``self.port`` before returning.
        """
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.bind, self.port))
        srv.listen(128)
        self.port = srv.getsockname()[1]
        self._srv = srv
        threading.Thread(target=self._accept, name="telepy-socks", daemon=True).start()
        return self.port

    def stop(self) -> None:
        """Signal shutdown and close the listening socket (best effort)."""
        self._stop.set()
        if self._srv:
            try:
                self._srv.close()
            except Exception:
                pass

    def _accept(self) -> None:
        """Accept loop: spawn a handler thread per incoming connection."""
        while not self._stop.is_set():
            try:
                cs, _addr = self._srv.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(cs,), daemon=True).start()

    def _handle(self, cs: socket.socket) -> None:
        """Run the SOCKS5 handshake for one client, then relay both directions.

        Negotiates the no-auth method, parses the CONNECT request (IPv4 / IPv6 /
        domain address types), dials the target through the tunnel, and on
        success splices the client and remote sockets together via ``_pipe``.
        """
        try:
            cs.settimeout(30)
            # greeting: ver, nmethods, methods...
            head = _recvn(cs, 2)
            if not head or head[0] != 0x05:
                cs.close()
                return
            _recvn(cs, head[1])  # methods (ignored; we offer no-auth)
            cs.sendall(b"\x05\x00")  # no authentication required
            # request: ver, cmd, rsv, atyp
            req = _recvn(cs, 4)
            if not req or req[0] != 0x05:
                cs.close()
                return
            cmd, atyp = req[1], req[3]
            if atyp == 0x01:
                host = socket.inet_ntoa(_recvn(cs, 4))
            elif atyp == 0x04:
                host = socket.inet_ntop(socket.AF_INET6, _recvn(cs, 16))
            elif atyp == 0x03:
                ln = _recvn(cs, 1)[0]
                host = _recvn(cs, ln).decode("idna", "replace")
            else:
                _reply(cs, 0x08)  # address type not supported
                cs.close()
                return
            port = struct.unpack(">H", _recvn(cs, 2))[0]
            if cmd != 0x01:  # only CONNECT
                _reply(cs, 0x07)
                cs.close()
                return
            try:
                remote = self._dial(host, port)
            except OSError:
                _reply(cs, 0x04)  # host unreachable
                cs.close()
                return
            _reply(cs, 0x00)  # success
            cs.settimeout(None)
            closing = threading.Event()
            threading.Thread(target=_pipe, args=(remote, cs, closing), daemon=True).start()
            _pipe(cs, remote, closing)
        except Exception:
            try:
                cs.close()
            except Exception:
                pass


def _recvn(sock: socket.socket, n: int) -> bytes:
    """Read exactly ``n`` bytes, or return b"" if the peer closes early."""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return b""
        buf += chunk
    return buf


def _reply(cs: socket.socket, code: int) -> None:
    """Send a SOCKS5 reply with the given status code and a zero BND.ADDR/PORT."""
    cs.sendall(b"\x05" + bytes([code]) + b"\x00\x01\x00\x00\x00\x00\x00\x00")
