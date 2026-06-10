"""UserspaceTunnel -- the running WireGuard data plane.

Architectural role: this is the lowest layer of the userspace stack. It owns the
single ICE-punched UDP socket and runs the entire WireGuard data plane in
userspace, on one dedicated background thread, so the same socket carries both
the encrypted tunnel and the teleport echo/consent traffic.

The background thread:
  * drives the initiator WireGuard handshake (noise.py);
  * re-keys before the session expires, so long-lived sessions stay up;
  * feeds the authenticated udp_echo keepalive (packets.py) that holds the
    teleport lease open;
  * decrypts inbound transport frames and hands the inner IP packets to an
    ``on_inner`` callback (the TUN pump or userspace TCP/IP stack).

WireGuard timers (see the module-level constants, all in seconds): an
established session is rekeyed after ``REKEY_AFTER_TIME`` and is considered dead
after ``REJECT_AFTER_TIME``; a pending handshake initiation is retransmitted
every ``REKEY_TIMEOUT``. All timing is measured against ``time.monotonic()`` so
it is immune to wall-clock adjustments.

Threading model: ``start()`` spawns one daemon thread that exclusively performs
socket I/O and session state transitions; ``send_inner()`` may be called from any
thread and is guarded by an internal lock. Normally kernel WireGuard would do
this sealing for us -- it is reimplemented here purely so the echo/consent stays
on the same socket as the tunnel.
"""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from . import noise
from .packets import echo_payload, ipv6_udp, is_echo_pong, session_secret_hash

# WireGuard timers (seconds) - from the protocol spec.
REKEY_AFTER_TIME = 110.0  # initiate rekey a bit before the 120s mark
REKEY_TIMEOUT = 5.0  # resend handshake init if no response
REJECT_AFTER_TIME = 180.0  # a session is dead after this; must rekey before


@dataclass
class EchoConfig:
    """Parameters for the authenticated udp_echo keepalive that holds the
    teleport lease open. Values are supplied by the signaling/connect result."""

    secret: str  # stun_session_secret string (hashed into the auth token)
    dst_addr: str  # udp_echo_addr  (e.g. fd37::1)
    dst_port: int  # udp_echo_port  (e.g. 34378)
    src_addr: str  # tunnel_addr    (e.g. fd37::2)
    interval: float = 1.5  # seconds between echo packets


@dataclass
class TunnelStats:
    """Observability counters and timestamps for the running tunnel. Updated by
    the background thread; read-only snapshot for callers."""

    handshakes: int = 0
    rekeys: int = 0
    pongs: int = 0
    rx_inner: int = 0
    tx_inner: int = 0
    established_at: float = 0.0
    last_pong_at: float = 0.0
    last_error: str = ""


class UserspaceTunnel:
    """Userspace WireGuard data plane bound to one ICE-punched UDP socket.

    Responsibilities: perform the initiator handshake and periodic rekey, seal
    outbound inner IP packets, open inbound transport frames, and run the echo
    keepalive that holds the teleport lease open.

    Threading/ownership: ``start()`` launches a single daemon thread that owns
    all socket I/O and session state. The thread is the sole writer of
    ``session``/``_recv``/``_pending``; ``send_inner()`` is the only method
    intended for use from other threads and takes ``_lock`` around the active
    session. The caller owns the socket's lifetime.

    Lifecycle: ``start()`` -> ``wait_ready()`` (blocks until the first handshake
    completes) -> ``send_inner()`` / receive via ``on_inner`` -> ``stop()``
    (signals the thread and joins it). WireGuard has no explicit close frame, so
    teardown simply drops the active session and stops driving the socket.
    """

    def __init__(
        self,
        sock: socket.socket,
        endpoint: tuple[str, int],
        local_static_priv: bytes,
        peer_static_pub: bytes,
        echo: EchoConfig | None = None,
        on_inner: Callable[[bytes], None] | None = None,
        wg_keepalive: float = 10.0,
    ) -> None:
        """Args:
        sock: the ICE-punched UDP socket; owned by the caller.
        endpoint: (host, port) of the peer's nominated WireGuard endpoint.
        local_static_priv: our static Curve25519 private key (raw bytes).
        peer_static_pub: the server's static Curve25519 public key (raw bytes).
        echo: keepalive config; if None, no echo traffic is sent.
        on_inner: callback invoked with each decrypted inner IP packet.
        wg_keepalive: seconds between empty WireGuard keepalive frames.
        """
        self.sock = sock
        self.endpoint = endpoint
        self._priv = local_static_priv
        self._peer = peer_static_pub
        self.echo = echo
        self.on_inner = on_inner
        self.wg_keepalive = wg_keepalive
        self._echo_hash = session_secret_hash(echo.secret) if echo else ""

        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.session: noise.TransportSession | None = None  # current tx session
        self._session_started = 0.0  # monotonic; for rekey timing
        self._recv: list[noise.TransportSession] = []  # decrypt: newest first
        self._pending: noise.Handshake | None = None
        self._pending_since = 0.0
        self._pending_is_rekey = False
        self.stats = TunnelStats()
        self.ready = threading.Event()  # set once first handshake completes

    def start(self) -> None:
        """Spawn the background data-plane thread and kick off the handshake."""
        self.sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._run, name="telepy-wg", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Signal the background thread to exit and join it (best effort)."""
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)

    def wait_ready(self, timeout: float = 15.0) -> bool:
        """Block until the first handshake completes. Returns False on timeout."""
        return self.ready.wait(timeout)

    def send_inner(self, ip_packet: bytes) -> bool:
        """Seal an inner IP packet and send it over the tunnel.

        This is the primary cross-thread entry point: callers (the TUN pump, the
        userspace TCP/IP stack, the echo loop) hand it a raw inner IP packet,
        which is encrypted under the current transport session and transmitted.

        Args:
            ip_packet: the raw inner IP packet (empty bytes => WG keepalive).

        Returns:
            True if the frame was sealed and sent; False if there is no live
            session yet or the send failed (error recorded in ``stats``).
        """
        with self._lock:
            s = self.session
            if s is None:
                return False
            data = s.seal(ip_packet)
            self.stats.tx_inner += 1
        try:
            self.sock.sendto(data, self.endpoint)
            return True
        except OSError as e:
            self.stats.last_error = f"send: {e}"
            return False

    def _send_raw(self, data: bytes) -> None:
        try:
            self.sock.sendto(data, self.endpoint)
        except OSError as e:
            self.stats.last_error = f"send: {e}"

    def _begin_handshake(self, now: float, rekey: bool) -> None:
        """Send a handshake initiation and record it as pending.

        ``now`` is a ``time.monotonic()`` timestamp; ``rekey`` distinguishes a
        rekey of an established session from the initial handshake (for stats).
        """
        hs = noise.Handshake(self._priv, self._peer)
        self._send_raw(hs.create_initiation())
        self._pending = hs
        self._pending_since = now
        self._pending_is_rekey = rekey

    def _run(self) -> None:
        """Background data-plane loop: handshake/rekey, keepalives, and receive.

        Runs until ``stop()`` is signalled. All timing decisions use
        ``time.monotonic()`` so they are unaffected by wall-clock changes.
        """
        last_echo = 0.0
        last_ka = 0.0
        echo_id = 0
        # Kick off the initial handshake immediately so wait_ready() can resolve.
        self._begin_handshake(time.monotonic(), rekey=False)
        while not self._stop.is_set():
            now = time.monotonic()

            # Retransmit a stalled handshake initiation after REKEY_TIMEOUT.
            if self._pending is not None and now - self._pending_since >= REKEY_TIMEOUT:
                self._begin_handshake(now, rekey=self._pending_is_rekey)
            # Proactively rekey an established session once it reaches
            # REKEY_AFTER_TIME, well before REJECT_AFTER_TIME would invalidate
            # it. Timed against the monotonic _session_started captured at
            # establishment -- NOT stats.established_at, which is also monotonic
            # but is reserved for observability.
            elif self._pending is None and self.session is not None and now - self._session_started >= REKEY_AFTER_TIME:
                self._begin_handshake(now, rekey=True)

            if self.session is not None:
                # Echo-keepalive loop: emit one authenticated udp_echo packet per
                # echo.interval. This is what holds the teleport lease open; the
                # source port walks through a 14-bit window so each probe is
                # distinct, and echo_id correlates the matching pong.
                if self.echo and now - last_echo >= self.echo.interval:
                    pkt = ipv6_udp(
                        self.echo.src_addr,
                        self.echo.dst_addr,
                        40000 + (echo_id & 0x3FFF),
                        self.echo.dst_port,
                        echo_payload(self._echo_hash, echo_id),
                    )
                    self.send_inner(pkt)
                    echo_id += 1
                    last_echo = now
                # WireGuard passive keepalive: an empty transport frame keeps the
                # NAT mapping and peer session fresh between real traffic.
                if self.wg_keepalive and now - last_ka >= self.wg_keepalive:
                    self.send_inner(b"")
                    last_ka = now

            self._drain()
            time.sleep(0.02)

        # Graceful teardown: WireGuard has no explicit close frame, so we simply
        # drop the active session and stop driving the socket.
        with self._lock:
            self.session = None

    def _drain(self) -> None:
        """Read and dispatch up to 64 datagrams from the socket (non-blocking).

        Bounded per call so the loop keeps servicing timers under heavy inbound
        traffic. Dispatches by WireGuard message type.
        """
        for _ in range(64):
            try:
                data, _src = self.sock.recvfrom(4096)
            except (TimeoutError, OSError):
                return
            if not data:
                continue
            kind = data[0]
            if kind == noise.MSG_RESPONSE and self._pending is not None:
                self._complete_handshake(data)
            elif kind == noise.MSG_TRANSPORT:
                self._handle_transport(data)
            elif kind == noise.MSG_COOKIE:
                self.stats.last_error = "got cookie reply (mac2 not implemented)"
            # STUN (magic-cookie) keepalives and anything else are ignored: the
            # server does not require consent freshness on the data plane.

    def _complete_handshake(self, data: bytes) -> None:
        """Consume a handshake response, promoting it to the active session.

        The new session becomes the sender for ``send_inner`` and is also
        prepended to the receive list so in-flight frames sealed under the
        previous key still decrypt during the rekey overlap.
        """
        try:
            new_session = self._pending.consume_response(data)
        except Exception as e:
            self.stats.last_error = f"handshake: {e}"
            return
        now = time.monotonic()
        with self._lock:
            self.session = new_session
            self._session_started = now
            self._recv.insert(0, new_session)
            del self._recv[2:]  # keep current + previous for in-flight decrypt
            self.stats.established_at = now
        if self._pending_is_rekey:
            self.stats.rekeys += 1
        else:
            self.stats.handshakes += 1
        self._pending = None
        self.ready.set()

    def _handle_transport(self, data: bytes) -> None:
        """Decrypt a transport frame and route the inner payload.

        Tries each known receive session (newest first), then drops keepalives
        and echo pongs (recording stats) before forwarding real inner IP packets
        to the ``on_inner`` callback.
        """
        inner = None
        for s in list(self._recv):
            inner = s.open(data)
            if inner is not None:
                break
        if inner is None:
            return
        if len(inner) == 0:
            return  # WG keepalive
        if is_echo_pong(inner):
            self.stats.pongs += 1
            self.stats.last_pong_at = time.monotonic()
            return
        self.stats.rx_inner += 1
        if self.on_inner is not None:
            self.on_inner(inner)
