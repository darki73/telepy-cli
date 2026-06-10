"""TLS over a non-fd socket (our TunnelSocket) via ssl.MemoryBIO.

ssl.wrap_socket needs a real file descriptor, which a userspace TunnelSocket
doesn't have. ssl's MemoryBIO interface lets us drive the TLS state machine
ourselves and shuttle the ciphertext over any send/recv object - exactly what we
need for `telepy http` against the console's HTTPS endpoints.
"""

from __future__ import annotations

import ssl


class TlsSocket:
    """A ``socket``-like (send/recv/close) TLS layer driven by ``ssl.MemoryBIO``.

    Wraps an inner socket-like object (typically a :class:`TunnelSocket`, which
    has no file descriptor) and runs the TLS state machine over a pair of memory
    BIOs: ``_in`` holds ciphertext received from the peer that has not yet been
    consumed by the TLS engine, and ``_out`` holds ciphertext the engine has
    produced and that must be written to the peer. Every TLS operation may
    demand more inbound ciphertext (``SSLWantReadError``); the ``_flush`` /
    ``_feed`` pump shuttles bytes between the BIOs and the inner socket until the
    operation can complete.

    Args:
        inner: The underlying socket-like transport (``sendall`` / ``recv`` /
            ``close``).
        server_hostname: SNI / hostname for the TLS handshake.
        verify: If False (default), disable certificate verification - the
            console presents a self-signed certificate.
    """

    def __init__(self, inner, server_hostname: str, verify: bool = False) -> None:
        self._inner = inner
        ctx = ssl.create_default_context()
        if not verify:  # console certs are self-signed
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self._in = ssl.MemoryBIO()
        self._out = ssl.MemoryBIO()
        self._tls = ctx.wrap_bio(self._in, self._out, server_hostname=server_hostname)
        self._handshake()

    def _flush(self) -> None:
        """Drain any pending outbound ciphertext from ``_out`` to the peer."""
        data = self._out.read()
        if data:
            self._inner.sendall(data)

    def _feed(self) -> bool:
        """Pull one ciphertext chunk from the peer into ``_in``.

        Returns:
            True if bytes were read; False on EOF (in which case ``write_eof``
            is signalled to the TLS engine).
        """
        chunk = self._inner.recv(65536)
        if not chunk:
            self._in.write_eof()
            return False
        self._in.write(chunk)
        return True

    def _handshake(self) -> None:
        """Pump the TLS handshake to completion.

        Loops calling ``do_handshake``: on each ``SSLWantReadError`` it flushes
        outbound handshake records and feeds inbound ones until the handshake
        finishes.

        Raises:
            OSError: The peer closed the connection mid-handshake.
        """
        while True:
            try:
                self._tls.do_handshake()
                self._flush()
                return
            except ssl.SSLWantReadError:
                self._flush()
                if not self._feed():
                    raise OSError("TLS handshake: connection closed") from None

    def send(self, data: bytes) -> int:
        """Encrypt and transmit ``data``; returns the plaintext byte count."""
        self._tls.write(bytes(data))
        self._flush()
        return len(data)

    sendall = send

    def recv(self, n: int) -> bytes:
        """Read up to ``n`` decrypted plaintext bytes.

        Drives the pump until the engine yields application data: a
        ``SSLWantReadError`` triggers a flush + feed, and a peer EOF or
        close-notify (``SSLZeroReturnError``) is reported as ``b""``.

        Returns:
            Up to ``n`` plaintext bytes, or ``b""`` at end of stream.
        """
        while True:
            try:
                return self._tls.read(n)
            except ssl.SSLWantReadError:
                self._flush()
                if not self._feed():
                    # Peer closed the transport; try one last drain of any
                    # buffered plaintext, then report clean EOF.
                    try:
                        return self._tls.read(n)
                    except (ssl.SSLWantReadError, ssl.SSLError):
                        return b""
            except ssl.SSLZeroReturnError:
                return b""

    def close(self) -> None:
        """Close the underlying transport (best-effort; no TLS close-notify)."""
        try:
            self._inner.close()
        except Exception:
            pass
