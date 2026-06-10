"""Minimal client-side userspace TCP/IP - Mode B (no admin, no TUN device).

A compact, client-only implementation of TCP over IPv4 (RFC 793 / RFC 9293)
that runs entirely in userspace, since this path has no kernel IP stack. It
rides on the UserspaceTunnel engine: inbound inner IPv4 packets arrive via
:meth:`UserspaceNet.on_inner`, and outbound segments leave through the
``send_inner`` callback the engine supplies.

Scope - just enough TCP to open client connections and move a reliable,
ordered byte stream:

  * active open only (SYN -> SYN/ACK -> ACK); no listen/accept.
  * cumulative acknowledgements and a single-MSS-at-a-time retransmit.
  * a send window bounded by the peer's advertised receive window.
  * RTO-driven retransmission with exponential backoff (no RTT estimation,
    no fast retransmit, no SACK).
  * simple out-of-order reassembly via a per-connection buffer.
  * graceful (FIN) and abortive (RST) teardown.

All sequence-number comparisons use 32-bit serial arithmetic (RFC 1982 style)
via the ``_add`` / ``_lt`` / ``_leq`` helpers, so wraparound past 2**32 is
handled correctly. There is no congestion control beyond honouring the peer's
window; the inner MSS is deliberately small so each segment fits inside a
WireGuard transport message inside the outer UDP datagram.

:meth:`UserspaceNet.dial` returns a :class:`TunnelSocket` exposing the
socket-like surface (``send`` / ``recv`` / ``sendall`` / ``close`` /
``settimeout``) that paramiko or a simple HTTP client expects.
"""

from __future__ import annotations

import random
import socket as _socket
import struct
import threading
import time

from .packets import inet_checksum

# TCP flags
FIN, SYN, RST, PSH, ACK, URG = 1, 2, 4, 8, 16, 32
_MASK = 0xFFFFFFFF
_OUR_MSS = 1300  # inner segment cap (fits inside WG inside the UDP socket)
_RCV_WND = 256 * 1024  # advertised receive window (no window scaling -> capped at 65535)
_RTO = 0.6  # base retransmit timeout (s)
_MAX_RETRIES = 8


def _add(a: int, b: int) -> int:
    """Add two values modulo 2**32 (TCP sequence-space addition)."""
    return (a + b) & _MASK


def _lt(a: int, b: int) -> bool:
    """Serial-arithmetic ``a < b`` in 32-bit sequence space (RFC 1982).

    Treats ``a`` as "before" ``b`` when the unsigned 32-bit difference
    ``a - b`` lands in the upper half of the space, which is the wrap-safe way
    to compare sequence numbers that may straddle the 2**32 boundary.
    """
    return ((a - b) & _MASK) > 0x7FFFFFFF


def _leq(a: int, b: int) -> bool:
    """Serial-arithmetic ``a <= b`` in 32-bit sequence space."""
    return a == b or _lt(a, b)


def _build_ipv4_tcp(
    src: str,
    dst: str,
    ip_id: int,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    window: int,
    payload: bytes = b"",
    mss: int | None = None,
) -> bytes:
    """Serialize one IPv4/TCP segment with correct checksums.

    Optionally emits a single MSS option (kind 2) padded to a 4-byte boundary,
    sizes the data-offset field accordingly, computes the TCP checksum over the
    pseudo-header + segment, and finally fills in the IPv4 header checksum.

    Args:
        src: Source IPv4 dotted-quad.
        dst: Destination IPv4 dotted-quad.
        ip_id: IPv4 identification field value.
        sport: TCP source port.
        dport: TCP destination port.
        seq: Sequence number of the first payload byte (or the control flag).
        ack: Acknowledgement number (meaningful when the ACK flag is set).
        flags: OR of the TCP flag constants (FIN/SYN/RST/PSH/ACK/URG).
        window: Advertised receive window (clamped to 0xFFFF - no scaling).
        payload: Segment data bytes.
        mss: If set, include an MSS option advertising this value.

    Returns:
        The complete IPv4/TCP packet ready to be tunnelled.
    """
    opts = b""
    if mss is not None:
        opts = struct.pack(">BBH", 2, 4, mss)  # MSS option (kind 2, len 4)
    while len(opts) % 4:
        opts += b"\x00"
    off = (20 + len(opts)) // 4
    tcp = (
        struct.pack(">HHIIHHHH", sport, dport, seq, ack, (off << 12) | flags, min(window, 0xFFFF), 0, 0)
        + opts
        + payload
    )
    pseudo = _socket.inet_aton(src) + _socket.inet_aton(dst) + struct.pack(">BBH", 0, 6, len(tcp))
    csum = inet_checksum(pseudo + tcp)
    tcp = tcp[:16] + struct.pack(">H", csum) + tcp[18:]
    total = 20 + len(tcp)
    ip = struct.pack(">BBHHHBBH", 0x45, 0, total, ip_id & 0xFFFF, 0x4000, 64, 6, 0)
    ip += _socket.inet_aton(src) + _socket.inet_aton(dst)
    ip = ip[:10] + struct.pack(">H", inet_checksum(ip)) + ip[12:]
    return ip + tcp


def _parse_ipv4_tcp(pkt: bytes):
    """Parse an inbound IPv4/TCP packet into a field dict, or ``None``.

    Returns ``None`` for anything that is not IPv4/TCP or is too short to hold a
    full TCP header. Honours the IPv4 header length (IHL) and the TCP data
    offset, extracts the MSS option if present, and returns the remaining bytes
    as ``payload``.

    Returns:
        A dict with keys ``src, dst, sport, dport, seq, ack, flags, window,
        mss, payload`` on success, otherwise ``None``.
    """
    if len(pkt) < 20 or (pkt[0] >> 4) != 4 or pkt[9] != 6:
        return None
    # WireGuard pads the decrypted inner packet to a 16-byte boundary; trust the
    # IPv4 total-length field and strip that padding (else it leaks into payload).
    total_len = struct.unpack(">H", pkt[2:4])[0]
    if 20 <= total_len <= len(pkt):
        pkt = pkt[:total_len]
    ihl = (pkt[0] & 0x0F) * 4
    if len(pkt) < ihl + 20:
        return None
    src = _socket.inet_ntoa(pkt[12:16])
    dst = _socket.inet_ntoa(pkt[16:20])
    t = pkt[ihl:]
    sport, dport, seq, ack, off_flags, window = struct.unpack(">HHIIHH", t[:16])
    data_off = (off_flags >> 12) * 4
    flags = off_flags & 0x3F
    opts = t[20:data_off]
    payload = t[data_off:]
    mss = None
    i = 0
    while i < len(opts):
        kind = opts[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        if i + 1 >= len(opts):
            break
        ln = opts[i + 1]
        if kind == 2 and ln == 4:
            mss = struct.unpack(">H", opts[i + 2 : i + 4])[0]
        i += max(ln, 2)
    return {
        "src": src,
        "dst": dst,
        "sport": sport,
        "dport": dport,
        "seq": seq,
        "ack": ack,
        "flags": flags,
        "window": window,
        "mss": mss,
        "payload": payload,
    }


class _Conn:
    """One client TCP connection (the transmission control block).

    Holds all per-connection state and runs the subset of the RFC 793 state
    machine needed for an active opener. Every public entry point
    (:meth:`connect`, :meth:`send`, :meth:`recv`, :meth:`close`,
    :meth:`on_segment`, :meth:`tick`) runs under ``self.lock``; ``self.cv``
    wakes blocked callers when state or buffers change. A background timer thread
    in :class:`UserspaceNet` calls :meth:`tick` to drive retransmission.

    State machine (subset actually reached here):

        CLOSED -> SYN_SENT -> ESTABLISHED
        active close:  ESTABLISHED -> FIN_WAIT_1 -> FIN_WAIT_2 -> TIME_WAIT
        passive close: ESTABLISHED -> CLOSE_WAIT -> LAST_ACK -> CLOSED
        any state, on RST: -> CLOSED (with ``error`` set)

    Send-side bookkeeping (left edge = ``snd_una``): ``send_q`` holds the
    unacknowledged application bytes such that ``send_q[0]`` corresponds to
    sequence ``snd_una``; ``snd_nxt`` is the next sequence to transmit, so the
    in-flight count is ``snd_nxt - snd_una`` (serial arithmetic). Receive-side:
    ``rcv_nxt`` is the next expected sequence, ``recv_buf`` is the delivered-to-
    app byte queue, and ``ooo`` buffers future, not-yet-contiguous segments
    keyed by their start sequence.

    Args:
        net: The owning :class:`UserspaceNet` (supplies the local IP and
            segment-sending path).
        lport: Our chosen ephemeral local port.
        rip: Remote IPv4 dotted-quad.
        rport: Remote port.
    """

    def __init__(self, net: UserspaceNet, lport: int, rip: str, rport: int) -> None:
        self.net = net
        self.lport, self.rip, self.rport = lport, rip, rport
        self.state = "CLOSED"
        self.lock = threading.Lock()
        self.cv = threading.Condition(self.lock)
        iss = random.randint(0, _MASK)  # initial send sequence (RFC 793 ISS)
        self.snd_una = iss  # oldest unacknowledged sequence
        self.snd_nxt = iss  # next sequence to send
        self.send_q = bytearray()  # unacked app bytes; send_q[0] == seq snd_una
        self.snd_wnd = 65535  # peer's advertised receive window
        self.send_mss = 536  # peer MSS (RFC 879 default until learned)
        self.rcv_nxt = 0  # next sequence we expect from the peer
        self.recv_buf = bytearray()  # in-order bytes awaiting the app
        self.ooo: dict[int, bytes] = {}  # out-of-order segments keyed by seq
        self.peer_fin = False
        self.fin_seq: int | None = None  # seq our FIN occupies, once sent
        self.want_close = False
        self.error: str | None = None
        self._last_send = 0.0
        self._retries = 0

    def _seg(self, flags: int, payload: bytes = b"", seq: int | None = None, mss: int | None = None) -> None:
        """Emit one segment, stamping our current ACK and receive window.

        The advertised window is the remaining room in ``recv_buf`` relative to
        ``_RCV_WND`` (never negative). ``seq`` defaults to ``snd_nxt``.
        """
        self.net._send(
            self.rip,
            self.lport,
            self.rport,
            self.snd_nxt if seq is None else seq,
            self.rcv_nxt,
            flags,
            max(0, _RCV_WND - len(self.recv_buf)),
            payload,
            mss,
        )

    def _ack(self) -> None:
        """Send a bare ACK advancing the peer on our current ``rcv_nxt``."""
        self._seg(ACK)

    def connect(self, timeout: float) -> None:
        """Perform the active open and block until ESTABLISHED or failure.

        Sends the SYN (carrying our MSS option), then waits on ``cv`` until
        :meth:`on_segment` transitions the connection to ESTABLISHED, an error
        is recorded, or ``timeout`` elapses.

        Args:
            timeout: Seconds to wait for the handshake to complete.

        Raises:
            OSError: The connection failed or timed out.
        """
        with self.lock:
            self.state = "SYN_SENT"
            self.snd_nxt = _add(self.snd_una, 1)  # SYN consumes 1
            self._seg(SYN, seq=self.snd_una, mss=_OUR_MSS)
            self._last_send = time.monotonic()
            deadline = time.monotonic() + timeout
            while self.state == "SYN_SENT" and self.error is None:
                if not self.cv.wait(timeout=max(0, deadline - time.monotonic())):
                    break
            if self.state != "ESTABLISHED":
                raise OSError(self.error or f"connect to {self.rip}:{self.rport} timed out")

    def send(self, data: bytes) -> int:
        """Queue ``data`` for transmission and pump what the window allows.

        Args:
            data: Application bytes to send.

        Returns:
            The number of bytes accepted (always ``len(data)``; the data is
            buffered in ``send_q`` and flushed as the window permits).

        Raises:
            OSError: The connection is not in a sendable state or has errored.
        """
        with self.lock:
            if self.state not in ("ESTABLISHED", "CLOSE_WAIT") or self.error:
                raise OSError(self.error or "socket not connected")
            self.send_q += data
            self._pump()
        return len(data)

    def _pump(self) -> None:
        """Transmit queued bytes up to the usable window, in MSS-sized segments.

        ``inflight`` (= ``snd_nxt - snd_una``) doubles as the offset into
        ``send_q`` of the first not-yet-sent byte. The usable window is the
        smaller of the peer's advertised window and a self-imposed burst cap;
        each iteration emits one PSH|ACK segment and advances ``snd_nxt``.
        """
        # send as much queued data as the window allows, MSS-sized
        inflight = (self.snd_nxt - self.snd_una) & _MASK
        sent_off = inflight
        while sent_off < len(self.send_q):
            window = min(self.snd_wnd, _OUR_MSS * 64)  # cap burst
            if inflight >= window:
                break
            chunk = bytes(self.send_q[sent_off : sent_off + self.send_mss])
            chunk = chunk[: max(0, window - inflight)]
            if not chunk:
                break
            self._seg(PSH | ACK, payload=chunk, seq=self.snd_nxt)
            self.snd_nxt = _add(self.snd_nxt, len(chunk))
            self._last_send = time.monotonic()
            inflight += len(chunk)
            sent_off += len(chunk)

    def _maybe_send_fin(self) -> None:
        """Send our FIN once the app asked to close and all data is acked.

        Deferred until ``send_q`` is empty so the FIN follows the last byte in
        sequence. Records the sequence the FIN occupies in ``fin_seq`` and moves
        to FIN_WAIT_1 (active close) or LAST_ACK (we were in CLOSE_WAIT).
        """
        if self.want_close and self.fin_seq is None and not self.send_q:
            self.fin_seq = self.snd_nxt
            self._seg(FIN | ACK, seq=self.snd_nxt)
            self.snd_nxt = _add(self.snd_nxt, 1)
            self._last_send = time.monotonic()
            self.state = "FIN_WAIT_1" if self.state == "ESTABLISHED" else "LAST_ACK"

    def close(self) -> None:
        """Begin a graceful close, sending our FIN if the send queue is drained.

        Idempotent: if already closed/timed-out/errored it simply marks the
        connection CLOSED and wakes any waiters.
        """
        with self.lock:
            if self.state in ("CLOSED", "TIME_WAIT") or self.error:
                self.state = "CLOSED"
                self.cv.notify_all()
                return
            self.want_close = True
            self._maybe_send_fin()

    def on_segment(self, s: dict) -> None:
        """Process one inbound segment through the state machine.

        Handles RST (abort), the SYN/ACK completing the active open, cumulative
        ACK processing (trimming acknowledged bytes - and a possible FIN - off
        the front of ``send_q`` and advancing the close states), in-order data
        and FIN delivery via :meth:`_accept_segment`, then re-pumps any pending
        data and sends our FIN if now appropriate. Always notifies ``cv``.

        Args:
            s: A parsed segment dict from :func:`_parse_ipv4_tcp`.
        """
        with self.lock:
            flags = s["flags"]
            if flags & RST:
                self.error = "connection reset"
                self.state = "CLOSED"
                self.cv.notify_all()
                return
            self.snd_wnd = s["window"]

            if self.state == "SYN_SENT":
                if (flags & SYN) and (flags & ACK):
                    if not _leq(s["ack"], self.snd_nxt) or _lt(s["ack"], self.snd_una):
                        return
                    self.snd_una = s["ack"]
                    self.rcv_nxt = _add(s["seq"], 1)
                    if s["mss"]:
                        self.send_mss = min(_OUR_MSS, s["mss"])
                    self.state = "ESTABLISHED"
                    self._ack()
                    self.cv.notify_all()
                return

            # ACK processing (drop acked bytes off the front of send_q). Only
            # accept an ACK that advances snd_una without passing snd_nxt.
            if flags & ACK and _lt(self.snd_una, s["ack"]) and _leq(s["ack"], self.snd_nxt):
                acked = (s["ack"] - self.snd_una) & _MASK
                # Our FIN consumes one sequence number but no send_q byte, so
                # discount it when computing how many data bytes were acked.
                fin_acked = self.fin_seq is not None and _leq(_add(self.fin_seq, 1), s["ack"])
                data_acked = acked - (1 if fin_acked else 0)
                if data_acked > 0:
                    del self.send_q[:data_acked]
                self.snd_una = s["ack"]
                self._retries = 0
                self._last_send = time.monotonic()
                if fin_acked and self.state == "FIN_WAIT_1":
                    self.state = "FIN_WAIT_2"
                elif fin_acked and self.state == "LAST_ACK":
                    self.state = "CLOSED"
                    self.cv.notify_all()

            # data / FIN in-order handling
            payload = s["payload"]
            if payload or (flags & FIN):
                self._accept_segment(s["seq"], payload, flags)

            with_data_pending = bool(self.send_q) and self.state in ("ESTABLISHED", "CLOSE_WAIT")
            if with_data_pending:
                self._pump()
            self._maybe_send_fin()
            self.cv.notify_all()

    def _accept_segment(self, seq: int, payload: bytes, flags: int) -> None:
        """Deliver in-order data/FIN, buffer the out-of-order, ACK either way.

        Three cases, in order:

          1. ``seq`` is behind ``rcv_nxt`` (a retransmit that may carry some new
             tail bytes): trim the already-seen prefix and re-evaluate.
          2. ``seq`` is still ahead of ``rcv_nxt`` (a gap): stash the payload in
             ``ooo`` for later stitching and send a duplicate ACK.
          3. ``seq`` equals ``rcv_nxt`` (in order): append to ``recv_buf``,
             advance ``rcv_nxt``, then drain any now-contiguous ``ooo`` segments.

        A FIN flag advances ``rcv_nxt`` by one and transitions the close state
        (ESTABLISHED -> CLOSE_WAIT, or FIN_WAIT_2 -> TIME_WAIT). Always ACKs.

        Args:
            seq: The segment's starting sequence number.
            payload: The segment's data bytes.
            flags: The segment's TCP flags (only FIN is consulted here).
        """
        if _lt(seq, self.rcv_nxt):  # old/retransmit (maybe partially new)
            drop = (self.rcv_nxt - seq) & _MASK
            seq = self.rcv_nxt
            payload = payload[drop:]
        if seq != self.rcv_nxt:
            if _lt(self.rcv_nxt, seq) and payload:
                self.ooo[seq] = payload  # future segment, buffer it
            self._ack()
            return
        # in order
        if payload:
            self.recv_buf += payload
            self.rcv_nxt = _add(self.rcv_nxt, len(payload))
            # stitch any contiguous out-of-order segments
            while self.rcv_nxt in self.ooo:
                nxt = self.ooo.pop(self.rcv_nxt)
                self.recv_buf += nxt
                self.rcv_nxt = _add(self.rcv_nxt, len(nxt))
        if flags & FIN:
            self.rcv_nxt = _add(self.rcv_nxt, 1)
            self.peer_fin = True
            if self.state == "ESTABLISHED":
                self.state = "CLOSE_WAIT"
            elif self.state == "FIN_WAIT_2":
                self.state = "TIME_WAIT"
        self._ack()

    def tick(self, now: float) -> None:
        """Retransmit-timer callback, invoked periodically by the timer thread.

        If anything is unacknowledged and the per-attempt RTO has elapsed,
        retransmits exactly one item from the left edge ``snd_una`` - one MSS of
        data, else the FIN, else the SYN or a window-probe ACK. The RTO grows
        exponentially with the retry count (capped at 2**6); exceeding
        :data:`_MAX_RETRIES` aborts the connection with an error.

        Args:
            now: A ``time.monotonic()`` timestamp.
        """
        with self.lock:
            unacked = (self.snd_nxt - self.snd_una) & _MASK
            if unacked == 0 or self.state in ("CLOSED", "TIME_WAIT"):
                return
            # Exponential backoff: wait RTO * 2**retries before resending.
            if now - self._last_send < _RTO * (2 ** min(self._retries, 6)):
                return
            self._retries += 1
            if self._retries > _MAX_RETRIES:
                self.error = "retransmit timeout"
                self.state = "CLOSED"
                self.cv.notify_all()
                return
            # retransmit from snd_una: one MSS of data (or the FIN)
            if self.send_q:
                chunk = bytes(self.send_q[: self.send_mss])
                self._seg(PSH | ACK, payload=chunk, seq=self.snd_una)
            elif self.fin_seq is not None:
                self._seg(FIN | ACK, seq=self.fin_seq)
            else:
                self._seg(
                    SYN if self.state == "SYN_SENT" else ACK,
                    seq=self.snd_una,
                    mss=_OUR_MSS if self.state == "SYN_SENT" else None,
                )
            self._last_send = now

    def recv(self, n: int, timeout: float | None) -> bytes:
        """Block until data is available, then return up to ``n`` bytes.

        Args:
            n: Maximum number of bytes to return.
            timeout: Seconds to wait, or ``None`` to block indefinitely.

        Returns:
            Up to ``n`` received bytes, or ``b""`` at a clean EOF (peer FIN or
            connection closed).

        Raises:
            OSError: The connection errored (e.g. reset).
            TimeoutError: No data arrived before ``timeout`` elapsed.
        """
        with self.lock:
            deadline = None if timeout is None else time.monotonic() + timeout
            while not self.recv_buf:
                if self.error:
                    raise OSError(self.error)
                if self.peer_fin or self.state in ("CLOSED", "TIME_WAIT"):
                    return b""  # clean EOF
                rem = None if deadline is None else max(0, deadline - time.monotonic())
                if rem == 0 or not self.cv.wait(timeout=rem):
                    raise TimeoutError("recv timed out")
            out = bytes(self.recv_buf[:n])
            del self.recv_buf[: len(out)]
            return out


class TunnelSocket:
    """A ``socket``-like facade over a :class:`_Conn`.

    Implements just the surface paramiko and a simple HTTP client touch
    (``send``/``sendall``/``recv``/``close``/``settimeout``/``setblocking`` plus
    a few introspection methods). ``recv`` translates the connection's
    :class:`TimeoutError` into ``socket.timeout`` so callers see standard socket
    semantics. ``fileno`` returns ``-1`` because there is no underlying fd; the
    ``_closed`` attribute exists because paramiko's ``stop_thread`` inspects it.
    """

    def __init__(self, conn: _Conn) -> None:
        self._c = conn
        self._timeout: float | None = None
        self._closed = False  # paramiko's stop_thread() inspects sock._closed

    def settimeout(self, t: float | None) -> None:
        self._timeout = t

    def gettimeout(self) -> float | None:
        return self._timeout

    def setsockopt(self, *_a) -> None:  # TCP_NODELAY etc. - no-op
        pass

    def getpeername(self):
        return (self._c.rip, self._c.rport)

    def getsockname(self):
        return (self._c.net.ip, self._c.lport)

    def fileno(self) -> int:
        return -1

    def setblocking(self, flag: bool) -> None:
        self._timeout = None if flag else 0.0

    def send(self, data: bytes) -> int:
        return self._c.send(bytes(data))

    def sendall(self, data: bytes) -> None:
        self._c.send(bytes(data))

    def recv(self, n: int) -> bytes:
        try:
            return self._c.recv(n, self._timeout)
        except TimeoutError as e:
            raise TimeoutError(str(e)) from e

    def close(self) -> None:
        self._closed = True
        self._c.close()

    def __enter__(self) -> TunnelSocket:
        return self

    def __exit__(self, *_a) -> None:
        self.close()


class UserspaceNet:
    """The connection table and outbound/inbound IPv4 router for this stack.

    Owns every live :class:`_Conn` keyed by ``(local_port, remote_ip,
    remote_port)``, assigns IPv4 identification values, and runs a daemon timer
    thread that drives per-connection retransmission via :meth:`_Conn.tick` and
    reaps CLOSED connections. The engine registers :meth:`on_inner` to receive
    decrypted inner IPv4 packets and supplies ``send_inner`` for egress.

    Args:
        ip: Our IPv4 address inside the tunnel (the source for all segments).
        send_inner: Callable taking a raw IPv4 packet and queuing it for
            WireGuard encapsulation.
    """

    def __init__(self, ip: str, send_inner) -> None:
        self.ip = ip
        self._send_inner = send_inner
        self._conns: dict[tuple[int, str, int], _Conn] = {}
        self._lock = threading.Lock()
        self._ip_id = random.randint(0, 0xFFFF)
        self._stop = threading.Event()
        self._timer = threading.Thread(target=self._tick_loop, name="telepy-tcp", daemon=True)
        self._timer.start()

    def stop(self) -> None:
        """Signal the timer thread to exit (connections are not torn down)."""
        self._stop.set()

    # outbound segment builder used by connections
    def _send(
        self,
        rip: str,
        lport: int,
        rport: int,
        seq: int,
        ack: int,
        flags: int,
        window: int,
        payload: bytes,
        mss: int | None,
    ) -> None:
        """Build one IPv4/TCP segment (with a fresh IP id) and hand it to egress."""
        self._ip_id = (self._ip_id + 1) & 0xFFFF
        pkt = _build_ipv4_tcp(self.ip, rip, self._ip_id, lport, rport, seq, ack, flags, window, payload, mss)
        self._send_inner(pkt)

    # registered as UserspaceTunnel.on_inner
    def on_inner(self, ip_packet: bytes) -> None:
        """Route a decrypted inner IPv4 packet to its connection.

        Drops anything that is not IPv4/TCP addressed to our ``ip``. A segment
        for a known flow is dispatched to that :class:`_Conn`; a segment for an
        unknown flow is answered with a RST (unless it is itself a RST), so the
        peer tears down state we no longer hold.

        Args:
            ip_packet: One decrypted inner IPv4 packet from the tunnel.
        """
        s = _parse_ipv4_tcp(ip_packet)
        if not s or s["dst"] != self.ip:
            return
        key = (s["dport"], s["src"], s["sport"])
        with self._lock:
            conn = self._conns.get(key)
        if conn is None:
            # unknown flow: RST it (unless it's already a RST)
            if not (s["flags"] & RST):
                self._send(s["src"], s["dport"], s["sport"], s["ack"], 0, RST, 0, b"", None)
            return
        conn.on_segment(s)

    def dial(self, host: str, port: int, timeout: float = 15.0) -> TunnelSocket:
        """Open a connection to ``host:port`` and return a :class:`TunnelSocket`.

        Allocates an unused ephemeral local port (retrying on collision),
        registers a :class:`_Conn`, and performs the active open. On failure the
        half-built connection is removed from the table before re-raising.

        Args:
            host: Remote IPv4 dotted-quad.
            port: Remote TCP port.
            timeout: Seconds to allow for the handshake.

        Returns:
            A connected :class:`TunnelSocket`.

        Raises:
            OSError: No local port could be allocated, or the connect failed.
        """
        for _ in range(10):
            lport = random.randint(49152, 65535)
            key = (lport, host, port)
            with self._lock:
                if key not in self._conns:
                    conn = _Conn(self, lport, host, port)
                    self._conns[key] = conn
                    break
        else:
            raise OSError("could not allocate a local port")
        try:
            conn.connect(timeout)
        except Exception:
            with self._lock:
                self._conns.pop(key, None)
            raise
        return TunnelSocket(conn)

    def _tick_loop(self) -> None:
        """Daemon loop: every 50 ms, tick each connection and reap CLOSED ones."""
        while not self._stop.wait(0.05):
            now = time.monotonic()
            with self._lock:
                conns = list(self._conns.items())
            for key, conn in conns:
                conn.tick(now)
                if conn.state == "CLOSED":
                    with self._lock:
                        self._conns.pop(key, None)
