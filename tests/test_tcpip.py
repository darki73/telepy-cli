"""Tests for the client-side userspace TCP/IP stack.

White-box tests for ``telepy.adapters.wireguard.userspace.tcpip``: the serial
(RFC 1982) arithmetic helpers, IPv4/TCP build/parse round-trips, the ``_Conn``
state machine (active open, data transfer, reassembly, RST/FIN teardown), the
``TunnelSocket`` facade, and ``UserspaceNet`` inbound routing.

No real sockets, subprocesses, sleeps, or admin privileges are used. The stack
emits segments through a ``send_inner`` callback and consumes inbound packets via
``UserspaceNet.on_inner`` / ``_Conn.on_segment``; we capture the former into a
list and craft the latter with ``_build_ipv4_tcp``. A few genuinely blocking
calls (``connect``/``recv``) are exercised from short-lived helper threads so a
bug can never hang the suite.
"""

import socket
import threading
import time

from telepy.adapters.wireguard.userspace import tcpip

OUR_IP = "10.0.0.2"
PEER_IP = "10.0.0.1"
PEER_PORT = 80
LPORT = 50000


# --------------------------------------------------------------------------- #
# harness
# --------------------------------------------------------------------------- #


class FakeNet:
    """A minimal stand-in exposing exactly what ``_Conn`` calls.

    ``_Conn`` only ever reaches into its ``net`` for ``net.ip`` and
    ``net._send(...)``. We capture every emitted segment (already parsed) so
    tests can assert on flags / seq / ack / payload without re-parsing.
    """

    def __init__(self, ip=OUR_IP):
        self.ip = ip
        self.sent = []  # list of parsed segment dicts
        self.raw = []  # list of raw outbound IPv4 packets
        self._ip_id = 0

    def _send(self, rip, lport, rport, seq, ack, flags, window, payload, mss):
        self._ip_id = (self._ip_id + 1) & 0xFFFF
        pkt = tcpip._build_ipv4_tcp(self.ip, rip, self._ip_id, lport, rport, seq, ack, flags, window, payload, mss)
        self.raw.append(pkt)
        self.sent.append(tcpip._parse_ipv4_tcp(pkt))


def make_conn(net=None):
    """A ``_Conn`` wired to a ``FakeNet`` (no timer thread involved)."""
    net = net or FakeNet()
    conn = tcpip._Conn(net, LPORT, PEER_IP, PEER_PORT)
    return conn, net


def peer_seg(
    seq, ack, flags, payload=b"", window=65535, mss=None, src=PEER_IP, dst=OUR_IP, sport=PEER_PORT, dport=LPORT
):
    """Craft a parsed inbound segment dict as if it came from the peer."""
    pkt = tcpip._build_ipv4_tcp(src, dst, 1, sport, dport, seq, ack, flags, window, payload, mss)
    return tcpip._parse_ipv4_tcp(pkt)


def establish(conn, net, peer_iss=1000, peer_mss=None):
    """Drive ``conn`` to ESTABLISHED via a threaded active open.

    Returns ``(peer_iss, our_iss)``. The SYN is sent from a helper thread (so
    the blocking ``connect`` cannot hang the test); we then hand it the crafted
    SYN/ACK and join.
    """
    err = []

    def run():
        try:
            conn.connect(timeout=2.0)
        except Exception as e:  # pragma: no cover - surfaced via err
            err.append(e)

    t = threading.Thread(target=run)
    t.start()
    # wait until the SYN has been emitted
    deadline = time.monotonic() + 2.0
    while not net.sent and time.monotonic() < deadline:
        time.sleep(0.001)
    assert net.sent, "no SYN emitted"
    our_iss = net.sent[0]["seq"]
    synack = peer_seg(peer_iss, tcpip._add(our_iss, 1), tcpip.SYN | tcpip.ACK, mss=peer_mss)
    conn.on_segment(synack)
    t.join(timeout=2.0)
    assert not t.is_alive(), "connect did not complete"
    assert not err, err
    return peer_iss, our_iss


# --------------------------------------------------------------------------- #
# serial arithmetic
# --------------------------------------------------------------------------- #


def test_add_wraps_modulo_2_32():
    assert tcpip._add(0, 1) == 1
    assert tcpip._add(tcpip._MASK, 1) == 0
    assert tcpip._add(tcpip._MASK, 2) == 1
    assert tcpip._add(2**32 - 5, 10) == 5


def test_lt_basic_ordering():
    assert tcpip._lt(1, 2) is True
    assert tcpip._lt(2, 1) is False
    assert tcpip._lt(5, 5) is False


def test_lt_across_wraparound_boundary():
    # 2**32-1 is "before" 1 in sequence space.
    assert tcpip._lt(2**32 - 1, 1) is True
    assert tcpip._lt(1, 2**32 - 1) is False
    # The midpoint is the ambiguous half-space edge.
    assert tcpip._lt(0, 0x7FFFFFFF) is True
    assert tcpip._lt(0, 0x80000001) is False


def test_leq():
    assert tcpip._leq(5, 5) is True
    assert tcpip._leq(4, 5) is True
    assert tcpip._leq(5, 4) is False
    assert tcpip._leq(2**32 - 1, 0) is True
    assert tcpip._leq(2**32 - 1, 2**32 - 1) is True


# --------------------------------------------------------------------------- #
# build / parse round-trip
# --------------------------------------------------------------------------- #


def test_build_parse_roundtrip_all_fields():
    payload = b"hello world"
    pkt = tcpip._build_ipv4_tcp(
        OUR_IP,
        PEER_IP,
        0x1234,
        1111,
        2222,
        seq=0xDEADBEEF,
        ack=0x01020304,
        flags=tcpip.PSH | tcpip.ACK,
        window=12345,
        payload=payload,
    )
    s = tcpip._parse_ipv4_tcp(pkt)
    assert s["src"] == OUR_IP
    assert s["dst"] == PEER_IP
    assert s["sport"] == 1111
    assert s["dport"] == 2222
    assert s["seq"] == 0xDEADBEEF
    assert s["ack"] == 0x01020304
    assert s["flags"] == (tcpip.PSH | tcpip.ACK)
    assert s["window"] == 12345
    assert s["payload"] == payload
    assert s["mss"] is None


def test_window_clamped_to_0xffff():
    pkt = tcpip._build_ipv4_tcp(OUR_IP, PEER_IP, 1, 1, 1, 0, 0, tcpip.ACK, 0x10000)
    s = tcpip._parse_ipv4_tcp(pkt)
    assert s["window"] == 0xFFFF


def test_mss_option_parsed():
    pkt = tcpip._build_ipv4_tcp(OUR_IP, PEER_IP, 1, 1, 1, 0, 0, tcpip.SYN, 65535, mss=1300)
    s = tcpip._parse_ipv4_tcp(pkt)
    assert s["mss"] == 1300
    assert s["payload"] == b""


def test_mss_present_with_payload():
    pkt = tcpip._build_ipv4_tcp(
        OUR_IP,
        PEER_IP,
        1,
        1,
        1,
        0,
        0,
        tcpip.SYN | tcpip.ACK,
        65535,
        payload=b"data",
        mss=536,
    )
    s = tcpip._parse_ipv4_tcp(pkt)
    assert s["mss"] == 536
    assert s["payload"] == b"data"


def test_wireguard_padding_is_stripped():
    # WireGuard pads the decrypted inner packet to a 16-byte boundary; the parser
    # must trust IPv4 total-length and drop the trailing zero bytes.
    payload = b"abc"
    pkt = tcpip._build_ipv4_tcp(OUR_IP, PEER_IP, 1, 1, 1, 0, 0, tcpip.PSH | tcpip.ACK, 65535, payload=payload)
    padded = pkt + b"\x00" * 13
    s = tcpip._parse_ipv4_tcp(padded)
    assert s is not None
    assert s["payload"] == payload  # padding excluded


def test_parse_rejects_too_short():
    assert tcpip._parse_ipv4_tcp(b"") is None
    assert tcpip._parse_ipv4_tcp(b"\x45" + b"\x00" * 10) is None


def test_parse_rejects_non_ipv4():
    pkt = tcpip._build_ipv4_tcp(OUR_IP, PEER_IP, 1, 1, 1, 0, 0, tcpip.ACK, 0)
    # Flip version nibble to 6 (keep IHL=5).
    bad = bytes([0x65]) + pkt[1:]
    assert tcpip._parse_ipv4_tcp(bad) is None


def test_parse_rejects_non_tcp():
    pkt = bytearray(tcpip._build_ipv4_tcp(OUR_IP, PEER_IP, 1, 1, 1, 0, 0, tcpip.ACK, 0))
    pkt[9] = 17  # protocol UDP, not TCP(6)
    assert tcpip._parse_ipv4_tcp(bytes(pkt)) is None


def test_parse_rejects_truncated_tcp_header():
    # IPv4 header present but TCP header truncated. The total-length field still
    # claims the full size (> actual), so the padding-strip slice is skipped and
    # the len < ihl + 20 guard fires.
    pkt = tcpip._build_ipv4_tcp(OUR_IP, PEER_IP, 1, 1, 1, 0, 0, tcpip.ACK, 0)
    truncated = pkt[:30]  # 20 IP + only 10 TCP bytes
    assert tcpip._parse_ipv4_tcp(truncated) is None


def test_all_flag_bits_roundtrip():
    flags = tcpip.FIN | tcpip.SYN | tcpip.RST | tcpip.PSH | tcpip.ACK | tcpip.URG
    pkt = tcpip._build_ipv4_tcp(OUR_IP, PEER_IP, 1, 1, 1, 0, 0, flags, 0)
    s = tcpip._parse_ipv4_tcp(pkt)
    assert s["flags"] == flags


# --------------------------------------------------------------------------- #
# active open
# --------------------------------------------------------------------------- #


def test_active_open_reaches_established_and_acks():
    conn, net = make_conn()
    peer_iss, our_iss = establish(conn, net, peer_iss=5000)
    assert conn.state == "ESTABLISHED"
    syn = net.sent[0]
    assert syn["flags"] == tcpip.SYN
    assert syn["mss"] == tcpip._OUR_MSS
    ack = net.sent[1]
    assert ack["flags"] == tcpip.ACK
    assert ack["ack"] == tcpip._add(peer_iss, 1)  # acks peer SYN
    assert ack["seq"] == tcpip._add(our_iss, 1)  # past our consumed SYN
    assert conn.rcv_nxt == tcpip._add(peer_iss, 1)
    assert conn.snd_una == tcpip._add(our_iss, 1)


def test_peer_mss_is_honored():
    conn, net = make_conn()
    establish(conn, net, peer_iss=7000, peer_mss=400)
    assert conn.send_mss == 400


def test_peer_mss_capped_at_our_mss():
    conn, net = make_conn()
    establish(conn, net, peer_iss=7000, peer_mss=9000)
    assert conn.send_mss == tcpip._OUR_MSS


def test_connect_times_out():
    conn, net = make_conn()
    t0 = time.monotonic()
    raised = []
    try:
        conn.connect(timeout=0.05)
    except OSError as e:
        raised.append(e)
    assert raised, "connect should have raised on timeout"
    assert "timed out" in str(raised[0])
    assert conn.state == "SYN_SENT"
    assert time.monotonic() - t0 < 1.0


# --------------------------------------------------------------------------- #
# data transfer
# --------------------------------------------------------------------------- #


def test_send_emits_psh_ack_with_bytes():
    conn, net = make_conn()
    _, our_iss = establish(conn, net, peer_iss=2000)
    base = len(net.sent)
    n = conn.send(b"payload-bytes")
    assert n == len(b"payload-bytes")
    seg = net.sent[base]
    assert seg["flags"] == (tcpip.PSH | tcpip.ACK)
    assert seg["payload"] == b"payload-bytes"
    assert seg["seq"] == tcpip._add(our_iss, 1)
    assert conn.snd_nxt == tcpip._add(our_iss, 1 + len(b"payload-bytes"))


def test_inbound_ack_advances_send_state_and_trims_queue():
    conn, net = make_conn()
    _, our_iss = establish(conn, net, peer_iss=2000)
    conn.send(b"abcdef")
    assert len(conn.send_q) == 6
    ack_to = tcpip._add(our_iss, 1 + 6)
    conn.on_segment(peer_seg(tcpip._add(2000, 1), ack_to, tcpip.ACK))
    assert conn.snd_una == ack_to
    assert len(conn.send_q) == 0  # fully acked, queue drained


def test_partial_ack_trims_only_acked_bytes():
    conn, net = make_conn()
    _, our_iss = establish(conn, net, peer_iss=2000)
    conn.send(b"abcdef")
    ack_to = tcpip._add(our_iss, 1 + 3)  # ack first 3 bytes
    conn.on_segment(peer_seg(tcpip._add(2000, 1), ack_to, tcpip.ACK))
    assert bytes(conn.send_q) == b"def"
    assert conn.snd_una == ack_to


def test_send_splits_into_mss_sized_segments():
    conn, net = make_conn()
    establish(conn, net, peer_iss=2000, peer_mss=4)  # tiny peer MSS
    base = len(net.sent)
    conn.send(b"0123456789")  # 10 bytes -> ceil(10/4) = 3 segments
    segs = net.sent[base:]
    assert len(segs) == 3
    assert b"".join(s["payload"] for s in segs) == b"0123456789"
    assert all(len(s["payload"]) <= 4 for s in segs)


def test_send_window_zero_blocks_transmission():
    conn, net = make_conn()
    establish(conn, net, peer_iss=2000)
    # Peer advertises a zero window.
    conn.on_segment(peer_seg(tcpip._add(2000, 1), conn.snd_una, tcpip.ACK, window=0))
    base = len(net.sent)
    conn.send(b"data")
    # Nothing should go out (window closed); bytes stay queued.
    assert len(net.sent) == base
    assert bytes(conn.send_q) == b"data"


def test_send_on_unconnected_raises():
    conn, _ = make_conn()  # still CLOSED
    raised = []
    try:
        conn.send(b"x")
    except OSError as e:
        raised.append(e)
    assert raised


# --------------------------------------------------------------------------- #
# inbound data / reassembly
# --------------------------------------------------------------------------- #


def test_inorder_data_delivered_via_recv():
    conn, net = make_conn()
    peer_iss, _ = establish(conn, net, peer_iss=3000)
    rcv = conn.rcv_nxt
    conn.on_segment(peer_seg(rcv, conn.snd_nxt, tcpip.PSH | tcpip.ACK, payload=b"hello"))
    out = conn.recv(100, timeout=1.0)
    assert out == b"hello"
    assert conn.rcv_nxt == tcpip._add(rcv, 5)
    # An ACK acknowledging the data was emitted.
    assert net.sent[-1]["flags"] & tcpip.ACK
    assert net.sent[-1]["ack"] == tcpip._add(rcv, 5)


def test_out_of_order_segment_buffered_then_stitched():
    conn, net = make_conn()
    establish(conn, net, peer_iss=3000)
    rcv = conn.rcv_nxt
    # Send the SECOND segment first (a gap before it).
    gap_seq = tcpip._add(rcv, 5)
    conn.on_segment(peer_seg(gap_seq, conn.snd_nxt, tcpip.PSH | tcpip.ACK, payload=b"WORLD"))
    assert gap_seq in conn.ooo
    assert not conn.recv_buf  # nothing delivered yet
    # Now fill the gap with the first segment.
    conn.on_segment(peer_seg(rcv, conn.snd_nxt, tcpip.PSH | tcpip.ACK, payload=b"hello"))
    out = conn.recv(100, timeout=1.0)
    assert out == b"helloWORLD"  # stitched in order
    assert not conn.ooo
    assert conn.rcv_nxt == tcpip._add(rcv, 10)


def test_duplicate_old_segment_acked_not_redelivered():
    conn, net = make_conn()
    establish(conn, net, peer_iss=3000)
    rcv = conn.rcv_nxt
    conn.on_segment(peer_seg(rcv, conn.snd_nxt, tcpip.PSH | tcpip.ACK, payload=b"hello"))
    assert conn.recv(100, timeout=1.0) == b"hello"
    base = len(net.sent)
    # Re-send the very same (now old) segment.
    conn.on_segment(peer_seg(rcv, conn.snd_nxt, tcpip.PSH | tcpip.ACK, payload=b"hello"))
    # An ACK is emitted but no new data is buffered.
    assert len(net.sent) > base
    assert net.sent[-1]["flags"] & tcpip.ACK
    assert not conn.recv_buf


def test_partial_retransmit_delivers_only_new_tail():
    conn, net = make_conn()
    establish(conn, net, peer_iss=3000)
    rcv = conn.rcv_nxt
    conn.on_segment(peer_seg(rcv, conn.snd_nxt, tcpip.PSH | tcpip.ACK, payload=b"hello"))
    assert conn.recv(100, timeout=1.0) == b"hello"
    # Retransmit overlapping older bytes plus 3 new bytes.
    conn.on_segment(peer_seg(rcv, conn.snd_nxt, tcpip.PSH | tcpip.ACK, payload=b"helloXYZ"))
    assert conn.recv(100, timeout=1.0) == b"XYZ"


def test_recv_returns_up_to_n_bytes():
    conn, net = make_conn()
    establish(conn, net, peer_iss=3000)
    rcv = conn.rcv_nxt
    conn.on_segment(peer_seg(rcv, conn.snd_nxt, tcpip.PSH | tcpip.ACK, payload=b"0123456789"))
    assert conn.recv(4, timeout=1.0) == b"0123"
    assert conn.recv(4, timeout=1.0) == b"4567"
    assert conn.recv(100, timeout=1.0) == b"89"


def test_recv_blocks_then_wakes_on_data():
    conn, net = make_conn()
    establish(conn, net, peer_iss=3000)
    rcv = conn.rcv_nxt
    got = []
    started = threading.Event()

    def reader():
        started.set()
        got.append(conn.recv(100, timeout=2.0))

    t = threading.Thread(target=reader)
    t.start()
    assert started.wait(1.0)
    # Deliver data while the reader is (about to be) blocked on the CV.
    conn.on_segment(peer_seg(rcv, conn.snd_nxt, tcpip.PSH | tcpip.ACK, payload=b"late"))
    t.join(timeout=2.0)
    assert not t.is_alive()
    assert got == [b"late"]


def test_recv_timeout_raises():
    conn, net = make_conn()
    establish(conn, net, peer_iss=3000)
    raised = []
    t0 = time.monotonic()
    try:
        conn.recv(10, timeout=0.05)
    except TimeoutError as e:
        raised.append(e)
    assert raised
    assert time.monotonic() - t0 < 1.0


# --------------------------------------------------------------------------- #
# teardown
# --------------------------------------------------------------------------- #


def test_inbound_rst_aborts_connection():
    conn, net = make_conn()
    establish(conn, net, peer_iss=4000)
    conn.on_segment(peer_seg(tcpip._add(4000, 1), conn.snd_una, tcpip.RST))
    assert conn.state == "CLOSED"
    assert conn.error == "connection reset"
    # recv now raises OSError (errored connection).
    raised = []
    try:
        conn.recv(10, timeout=1.0)
    except OSError as e:
        raised.append(e)
    assert raised
    # send also raises.
    raised2 = []
    try:
        conn.send(b"x")
    except OSError as e:
        raised2.append(e)
    assert raised2


def test_peer_fin_yields_clean_eof():
    conn, net = make_conn()
    establish(conn, net, peer_iss=4000)
    rcv = conn.rcv_nxt
    # Peer sends FIN (no data).
    conn.on_segment(peer_seg(rcv, conn.snd_nxt, tcpip.FIN | tcpip.ACK))
    assert conn.state == "CLOSE_WAIT"
    assert conn.peer_fin
    assert conn.recv(10, timeout=1.0) == b""  # clean EOF


def test_fin_with_trailing_data_then_eof():
    conn, net = make_conn()
    establish(conn, net, peer_iss=4000)
    rcv = conn.rcv_nxt
    conn.on_segment(peer_seg(rcv, conn.snd_nxt, tcpip.FIN | tcpip.PSH | tcpip.ACK, payload=b"bye"))
    assert conn.recv(10, timeout=1.0) == b"bye"
    assert conn.recv(10, timeout=1.0) == b""  # EOF after buffered data


def test_active_close_sends_fin_and_completes():
    conn, net = make_conn()
    establish(conn, net, peer_iss=4000)
    base = len(net.sent)
    conn.close()
    fin = net.sent[base]
    assert fin["flags"] & tcpip.FIN
    assert conn.state == "FIN_WAIT_1"
    fin_seq = conn.fin_seq
    # Peer acks our FIN -> FIN_WAIT_2.
    conn.on_segment(peer_seg(tcpip._add(4000, 1), tcpip._add(fin_seq, 1), tcpip.ACK))
    assert conn.state == "FIN_WAIT_2"
    # Peer FINs -> TIME_WAIT.
    conn.on_segment(peer_seg(tcpip._add(4000, 1), tcpip._add(fin_seq, 1), tcpip.FIN | tcpip.ACK))
    assert conn.state == "TIME_WAIT"


def test_close_after_peer_fin_is_last_ack():
    conn, net = make_conn()
    establish(conn, net, peer_iss=4000)
    rcv = conn.rcv_nxt
    conn.on_segment(peer_seg(rcv, conn.snd_nxt, tcpip.FIN | tcpip.ACK))
    assert conn.state == "CLOSE_WAIT"
    fin_seq_before = conn.snd_nxt
    conn.close()
    assert conn.state == "LAST_ACK"
    assert conn.fin_seq == fin_seq_before
    # Peer acks our FIN -> CLOSED.
    conn.on_segment(peer_seg(tcpip._add(rcv, 1), tcpip._add(fin_seq_before, 1), tcpip.ACK))
    assert conn.state == "CLOSED"


def test_close_when_already_closed_is_idempotent():
    conn, net = make_conn()
    establish(conn, net, peer_iss=4000)
    conn.on_segment(peer_seg(tcpip._add(4000, 1), conn.snd_una, tcpip.RST))
    assert conn.state == "CLOSED"
    conn.close()  # must not raise
    assert conn.state == "CLOSED"


def test_fin_deferred_until_send_queue_drains():
    conn, net = make_conn()
    _, our_iss = establish(conn, net, peer_iss=4000, peer_mss=4)
    # Close the window so queued data cannot flush.
    conn.on_segment(peer_seg(tcpip._add(4000, 1), conn.snd_una, tcpip.ACK, window=0))
    conn.send(b"abcdef")
    base = len(net.sent)
    conn.close()
    # No FIN yet: send_q is non-empty.
    assert all(not (s["flags"] & tcpip.FIN) for s in net.sent[base:])
    assert conn.fin_seq is None
    assert conn.want_close
    # Reopen the window (no new ack): the queued data now flushes via _pump, and
    # because send_q is still unacked the FIN is still deferred.
    conn.on_segment(peer_seg(tcpip._add(4000, 1), conn.snd_una, tcpip.ACK, window=65535))
    assert bytes(conn.send_q) == b"abcdef"  # still unacked, but now in flight
    assert conn.snd_nxt == tcpip._add(our_iss, 1 + 6)
    assert conn.fin_seq is None  # FIN waits for the data to be acked
    # Now ack all six data bytes -> queue drains, then the FIN follows.
    ack_all = tcpip._add(our_iss, 1 + 6)
    conn.on_segment(peer_seg(tcpip._add(4000, 1), ack_all, tcpip.ACK, window=65535))
    assert not conn.send_q
    assert conn.fin_seq is not None
    assert any(s["flags"] & tcpip.FIN for s in net.sent)


# --------------------------------------------------------------------------- #
# retransmission (tick)
# --------------------------------------------------------------------------- #


def test_tick_retransmits_unacked_data_after_rto():
    conn, net = make_conn()
    establish(conn, net, peer_iss=2000, peer_mss=100)
    conn.send(b"retransmit-me")
    base = len(net.sent)
    # Force the RTO to look elapsed.
    conn.tick(conn._last_send + tcpip._RTO + 1.0)
    assert len(net.sent) > base
    assert net.sent[-1]["payload"] == b"retransmit-me"
    assert net.sent[-1]["seq"] == conn.snd_una


def test_tick_noop_when_nothing_unacked():
    conn, net = make_conn()
    establish(conn, net, peer_iss=2000)
    base = len(net.sent)
    conn.tick(conn._last_send + 100.0)  # nothing in flight
    assert len(net.sent) == base


def test_tick_aborts_after_max_retries():
    conn, net = make_conn()
    establish(conn, net, peer_iss=2000)
    conn.send(b"x")
    now = conn._last_send
    for _ in range(tcpip._MAX_RETRIES + 2):
        now += tcpip._RTO * (2**6) + 1.0
        conn.tick(now)
        if conn.state == "CLOSED":
            break
    assert conn.state == "CLOSED"
    assert conn.error == "retransmit timeout"


# --------------------------------------------------------------------------- #
# TunnelSocket
# --------------------------------------------------------------------------- #


def test_tunnelsocket_recv_timeout_raises_socket_timeout():
    conn, net = make_conn()
    establish(conn, net, peer_iss=3000)
    sock = tcpip.TunnelSocket(conn)
    sock.settimeout(0.05)
    raised = []
    try:
        sock.recv(10)
    except TimeoutError as e:  # alias of TimeoutError in modern Python
        raised.append(e)
    assert raised


def test_tunnelsocket_send_and_recv_roundtrip():
    conn, net = make_conn()
    establish(conn, net, peer_iss=3000)
    sock = tcpip.TunnelSocket(conn)
    base = len(net.sent)
    assert sock.send(b"hi") == 2
    assert net.sent[base]["payload"] == b"hi"
    conn.on_segment(peer_seg(conn.rcv_nxt, conn.snd_nxt, tcpip.PSH | tcpip.ACK, payload=b"yo"))
    sock.settimeout(1.0)
    assert sock.recv(10) == b"yo"


def test_tunnelsocket_sendall():
    conn, net = make_conn()
    establish(conn, net, peer_iss=3000)
    sock = tcpip.TunnelSocket(conn)
    base = len(net.sent)
    assert sock.sendall(b"chunk") is None
    assert net.sent[base]["payload"] == b"chunk"


def test_tunnelsocket_close_sets_closed_flag():
    conn, net = make_conn()
    establish(conn, net, peer_iss=3000)
    sock = tcpip.TunnelSocket(conn)
    assert sock._closed is False
    sock.close()
    assert sock._closed is True


def test_tunnelsocket_introspection_and_timeout_accessors():
    conn, net = make_conn()
    establish(conn, net, peer_iss=3000)
    sock = tcpip.TunnelSocket(conn)
    assert sock.getpeername() == (PEER_IP, PEER_PORT)
    assert sock.getsockname() == (OUR_IP, LPORT)
    assert sock.fileno() == -1
    sock.settimeout(2.5)
    assert sock.gettimeout() == 2.5
    sock.setblocking(False)
    assert sock.gettimeout() == 0.0
    sock.setblocking(True)
    assert sock.gettimeout() is None
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)  # no-op


def test_tunnelsocket_context_manager_closes():
    conn, net = make_conn()
    establish(conn, net, peer_iss=3000)
    sock = tcpip.TunnelSocket(conn)
    with sock as s:
        assert s is sock
    assert sock._closed is True


# --------------------------------------------------------------------------- #
# UserspaceNet routing
# --------------------------------------------------------------------------- #


def test_usnet_send_builds_and_emits_packet():
    captured = []
    net = tcpip.UserspaceNet(OUR_IP, captured.append)
    try:
        net._send(PEER_IP, LPORT, PEER_PORT, 1, 2, tcpip.ACK, 1000, b"data", None)
        assert len(captured) == 1
        s = tcpip._parse_ipv4_tcp(captured[0])
        assert s["src"] == OUR_IP and s["dst"] == PEER_IP
        assert s["sport"] == LPORT and s["dport"] == PEER_PORT
        assert s["payload"] == b"data"
    finally:
        net.stop()


def test_usnet_ignores_packet_not_for_our_ip():
    captured = []
    net = tcpip.UserspaceNet(OUR_IP, captured.append)
    try:
        # Addressed to someone else.
        pkt = tcpip._build_ipv4_tcp(PEER_IP, "10.9.9.9", 1, PEER_PORT, LPORT, 1, 0, tcpip.SYN, 0)
        net.on_inner(pkt)
        assert captured == []  # silently dropped, no RST
    finally:
        net.stop()


def test_usnet_ignores_non_ipv4_packet():
    captured = []
    net = tcpip.UserspaceNet(OUR_IP, captured.append)
    try:
        net.on_inner(b"\x60" + b"\x00" * 40)  # IPv6-ish garbage
        assert captured == []
    finally:
        net.stop()


def test_usnet_replies_rst_to_unknown_flow():
    captured = []
    net = tcpip.UserspaceNet(OUR_IP, captured.append)
    try:
        # A segment for a flow we don't have.
        pkt = tcpip._build_ipv4_tcp(PEER_IP, OUR_IP, 1, PEER_PORT, LPORT, 999, 1234, tcpip.ACK, 0)
        net.on_inner(pkt)
        assert len(captured) == 1
        rst = tcpip._parse_ipv4_tcp(captured[0])
        assert rst["flags"] == tcpip.RST
        assert rst["dst"] == PEER_IP
        # Our RST's seq mirrors the incoming ack.
        assert rst["seq"] == 1234
    finally:
        net.stop()


def test_usnet_does_not_rst_an_inbound_rst():
    captured = []
    net = tcpip.UserspaceNet(OUR_IP, captured.append)
    try:
        pkt = tcpip._build_ipv4_tcp(PEER_IP, OUR_IP, 1, PEER_PORT, LPORT, 0, 0, tcpip.RST, 0)
        net.on_inner(pkt)
        assert captured == []  # no RST-to-RST loop
    finally:
        net.stop()


def test_usnet_dispatches_to_known_connection():
    captured = []
    net = tcpip.UserspaceNet(OUR_IP, captured.append)
    try:
        conn = tcpip._Conn(net, LPORT, PEER_IP, PEER_PORT)
        # Register the flow under its lookup key (dport, src, sport).
        key = (LPORT, PEER_IP, PEER_PORT)
        with net._lock:
            net._conns[key] = conn
        # Drive a manual SYN_SENT so the SYN/ACK lands meaningfully.
        with conn.lock:
            conn.state = "SYN_SENT"
            conn.snd_nxt = tcpip._add(conn.snd_una, 1)
        synack = tcpip._build_ipv4_tcp(
            PEER_IP,
            OUR_IP,
            1,
            PEER_PORT,
            LPORT,
            8000,
            tcpip._add(conn.snd_una, 1),
            tcpip.SYN | tcpip.ACK,
            65535,
            mss=1200,
        )
        net.on_inner(synack)
        assert conn.state == "ESTABLISHED"
        assert conn.send_mss == 1200
        # An ACK was emitted through the real send path.
        assert captured, "expected an outbound ACK"
        last = tcpip._parse_ipv4_tcp(captured[-1])
        assert last["flags"] == tcpip.ACK
    finally:
        net.stop()


def test_usnet_dial_allocates_and_cleans_up_on_timeout():
    captured = []
    net = tcpip.UserspaceNet(OUR_IP, captured.append)
    try:
        raised = []
        try:
            net.dial(PEER_IP, PEER_PORT, timeout=0.05)
        except OSError as e:
            raised.append(e)
        assert raised  # handshake never completes -> timeout
        # The half-built connection is removed from the table.
        with net._lock:
            assert all(k[1:] != (PEER_IP, PEER_PORT) for k in net._conns)
    finally:
        net.stop()


def test_usnet_dial_succeeds_with_responding_peer():
    captured = []
    net_box = {}

    def responder(pkt):
        captured.append(pkt)
        s = tcpip._parse_ipv4_tcp(pkt)
        if s and (s["flags"] & tcpip.SYN) and not (s["flags"] & tcpip.ACK):
            net = net_box["net"]
            synack = tcpip._build_ipv4_tcp(
                s["dst"],
                s["src"],
                1,
                s["dport"],
                s["sport"],
                9000,
                tcpip._add(s["seq"], 1),
                tcpip.SYN | tcpip.ACK,
                65535,
                mss=1000,
            )
            # Deliver on a thread so we don't reenter while holding conn.lock.
            threading.Thread(target=net.on_inner, args=(synack,)).start()

    net = tcpip.UserspaceNet(OUR_IP, responder)
    net_box["net"] = net
    try:
        sock = net.dial(PEER_IP, PEER_PORT, timeout=2.0)
        assert isinstance(sock, tcpip.TunnelSocket)
        assert sock._c.state == "ESTABLISHED"
        assert sock.getpeername() == (PEER_IP, PEER_PORT)
    finally:
        net.stop()
