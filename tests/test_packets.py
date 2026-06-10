"""Tests for the inner-packet helpers in the userspace data plane.

White-box tests for ``telepy.adapters.wireguard.userspace.packets``: the
hand-built IPv6/UDP and IPv4/ICMP datagrams, the Internet checksum, and the
``udp_echo`` keepalive encoding/recognition helpers. No sockets are opened -
only ``socket.inet_pton``/``inet_ntop``/``inet_aton`` pure conversions are used.
"""

import base64
import hashlib
import socket
import struct

from telepy.adapters.wireguard.userspace import packets

# inet_checksum


def test_inet_checksum_known_value():
    # RFC 1071 worked example: words 0x0001 0xf203 0xf4f5 0xf6f7 -> 0x220d.
    data = struct.pack(">HHHH", 0x0001, 0xF203, 0xF4F5, 0xF6F7)
    assert packets.inet_checksum(data) == 0x220D


def test_inet_checksum_recheck_is_zero_or_ffff():
    # A buffer that already carries its own correct checksum re-checksums to
    # 0x0000 internally, which RFC-1071-quirk turns into 0xFFFF on return.
    payload = struct.pack(">HHHH", 0x0001, 0xF203, 0xF4F5, 0xF6F7)
    csum = packets.inet_checksum(payload)
    # Embed the checksum into the buffer and re-run.
    full = payload + struct.pack(">H", csum)
    re = packets.inet_checksum(full)
    assert re in (0x0000, 0xFFFF)


def test_inet_checksum_odd_length_zero_padded():
    # An odd-length buffer is padded with a trailing zero byte, so it must
    # produce the same checksum as the explicitly-padded even-length buffer.
    odd = b"\x12\x34\x56"
    padded = b"\x12\x34\x56\x00"
    assert packets.inet_checksum(odd) == packets.inet_checksum(padded)


def test_inet_checksum_zero_result_returned_as_ffff():
    # 0xFFFF + 0x0001 wraps: sum folds to 0x0000, complement is 0xFFFF... but
    # the canonical "all data sums to ones" case is two words summing to
    # 0xFFFF, whose complement is 0x0000 -> coerced to 0xFFFF.
    data = struct.pack(">HH", 0xFFFF, 0x0000)
    assert packets.inet_checksum(data) == 0xFFFF


def test_inet_checksum_never_returns_zero():
    # Across a sweep of inputs the function must never return the bare 0x0000.
    for i in range(0, 0x2000, 7):
        data = struct.pack(">HH", i, (i * 3) & 0xFFFF)
        assert packets.inet_checksum(data) != 0x0000


def test_inet_checksum_empty_input():
    # No bytes -> sum 0 -> complement 0xFFFF (quirked from 0).
    assert packets.inet_checksum(b"") == 0xFFFF


# ipv6_udp


def _parse_ipv6_udp(pkt):
    """Hand-parse an IPv6/UDP datagram into its salient fields."""
    version = pkt[0] >> 4
    payload_len = struct.unpack(">H", pkt[4:6])[0]
    next_header = pkt[6]
    hop_limit = pkt[7]
    src = pkt[8:24]
    dst = pkt[24:40]
    sport, dport, udp_len, csum = struct.unpack(">HHHH", pkt[40:48])
    udp_payload = pkt[48:]
    return {
        "version": version,
        "payload_len": payload_len,
        "next_header": next_header,
        "hop_limit": hop_limit,
        "src": src,
        "dst": dst,
        "sport": sport,
        "dport": dport,
        "udp_len": udp_len,
        "csum": csum,
        "udp_payload": udp_payload,
    }


def test_ipv6_udp_header_fields():
    payload = b"hello-world"
    pkt = packets.ipv6_udp("fd37::2", "fd37::1", 4242, 6464, payload)
    f = _parse_ipv6_udp(pkt)
    assert f["version"] == 6
    assert f["next_header"] == 17
    assert f["payload_len"] == 8 + len(payload)
    assert f["udp_len"] == 8 + len(payload)
    assert f["sport"] == 4242
    assert f["dport"] == 6464
    assert f["hop_limit"] == 64
    assert f["udp_payload"] == payload


def test_ipv6_udp_addresses_round_trip():
    pkt = packets.ipv6_udp("fd37::2", "fd37::1", 1, 2, b"x")
    f = _parse_ipv6_udp(pkt)
    assert socket.inet_ntop(socket.AF_INET6, f["src"]) == "fd37::2"
    assert socket.inet_ntop(socket.AF_INET6, f["dst"]) == "fd37::1"


def test_ipv6_udp_checksum_verifies():
    payload = b"keepalive-body-123"
    src6, dst6 = "fd37::2", "fd37::1"
    pkt = packets.ipv6_udp(src6, dst6, 4242, 6464, payload)
    src = socket.inet_pton(socket.AF_INET6, src6)
    dst = socket.inet_pton(socket.AF_INET6, dst6)
    udp_len = 8 + len(payload)
    pseudo = src + dst + struct.pack(">I", udp_len) + b"\x00\x00\x00" + bytes([17])
    udp_segment = pkt[40:]  # UDP header (with checksum in place) + payload
    # Recomputing over the pseudo-header + segment-with-checksum yields 0/0xffff.
    assert packets.inet_checksum(pseudo + udp_segment) in (0x0000, 0xFFFF)


def test_ipv6_udp_empty_payload():
    pkt = packets.ipv6_udp("fd37::2", "fd37::1", 100, 200, b"")
    f = _parse_ipv6_udp(pkt)
    assert f["payload_len"] == 8
    assert f["udp_len"] == 8
    assert f["udp_payload"] == b""
    assert len(pkt) == 48


def test_ipv6_udp_total_length():
    payload = b"abcd"
    pkt = packets.ipv6_udp("fd37::2", "fd37::1", 1, 2, payload)
    # 40-byte IPv6 header + 8-byte UDP header + payload.
    assert len(pkt) == 40 + 8 + len(payload)


# ipv4_icmp_echo


def _parse_ipv4(pkt):
    version = pkt[0] >> 4
    ihl = pkt[0] & 0x0F
    total_len = struct.unpack(">H", pkt[2:4])[0]
    proto = pkt[9]
    hdr_csum = struct.unpack(">H", pkt[10:12])[0]
    return {
        "version": version,
        "ihl": ihl,
        "total_len": total_len,
        "proto": proto,
        "hdr_csum": hdr_csum,
        "header": pkt[: ihl * 4],
        "rest": pkt[ihl * 4 :],
    }


def test_ipv4_icmp_echo_header_fields():
    payload = b"ping-payload"
    pkt = packets.ipv4_icmp_echo("192.168.1.10", "192.168.1.1", 0x1234, 7, payload)
    f = _parse_ipv4(pkt)
    assert f["version"] == 4
    assert f["ihl"] == 5  # 20-byte header
    assert f["proto"] == 1  # ICMP
    assert f["total_len"] == 20 + 8 + len(payload)


def test_ipv4_icmp_echo_icmp_type_is_request():
    payload = b"q"
    pkt = packets.ipv4_icmp_echo("10.0.0.2", "10.0.0.1", 1, 1, payload)
    icmp = pkt[20:]
    icmp_type = icmp[0]
    icmp_code = icmp[1]
    assert icmp_type == 8  # echo request
    assert icmp_code == 0


def test_ipv4_header_checksum_verifies():
    pkt = packets.ipv4_icmp_echo("10.0.0.2", "10.0.0.1", 0xABCD, 3, b"data")
    header = pkt[:20]
    assert packets.inet_checksum(header) in (0x0000, 0xFFFF)


def test_ipv4_icmp_checksum_verifies():
    pkt = packets.ipv4_icmp_echo("10.0.0.2", "10.0.0.1", 0xABCD, 3, b"data")
    icmp = pkt[20:]
    assert packets.inet_checksum(icmp) in (0x0000, 0xFFFF)


def test_ipv4_icmp_echo_ident_and_seq():
    pkt = packets.ipv4_icmp_echo("10.0.0.2", "10.0.0.1", 0x4242, 0x0009, b"")
    icmp = pkt[20:]
    _type, _code, _csum, ident, seq = struct.unpack(">BBHHH", icmp[:8])
    assert ident == 0x4242
    assert seq == 0x0009


def test_ipv4_icmp_echo_addresses():
    pkt = packets.ipv4_icmp_echo("192.168.5.5", "8.8.8.8", 1, 1, b"")
    assert socket.inet_ntoa(pkt[12:16]) == "192.168.5.5"
    assert socket.inet_ntoa(pkt[16:20]) == "8.8.8.8"


def test_ipv4_icmp_echo_ident_masked():
    # Values above 16 bits are masked to the low 16 bits.
    pkt = packets.ipv4_icmp_echo("10.0.0.2", "10.0.0.1", 0x1_0001, 0x1_0002, b"")
    icmp = pkt[20:]
    _t, _c, _cs, ident, seq = struct.unpack(">BBHHH", icmp[:8])
    assert ident == 0x0001
    assert seq == 0x0002


# is_icmp4_reply


def _build_icmp4_packet(icmp_type):
    """Minimal IPv4/ICMP packet with the given ICMP type byte at offset 20."""
    icmp = struct.pack(">BBHHH", icmp_type, 0, 0, 1, 1) + b"payload!"
    total = 20 + len(icmp)
    hdr = struct.pack(">BBHHHBBH", 0x45, 0, total, 1, 0, 64, 1, 0)
    hdr += socket.inet_aton("10.0.0.1") + socket.inet_aton("10.0.0.2")
    return hdr + icmp


def test_is_icmp4_reply_true_for_echo_reply():
    pkt = _build_icmp4_packet(0)  # type 0 == echo reply
    assert packets.is_icmp4_reply(pkt) is True


def test_is_icmp4_reply_false_for_echo_request():
    pkt = _build_icmp4_packet(8)  # type 8 == echo request
    assert packets.is_icmp4_reply(pkt) is False


def test_is_icmp4_reply_false_for_real_request():
    # A genuine request built by the module under test must not look like a reply.
    pkt = packets.ipv4_icmp_echo("10.0.0.2", "10.0.0.1", 1, 1, b"abcdefgh")
    assert packets.is_icmp4_reply(pkt) is False


def test_is_icmp4_reply_false_too_short():
    assert packets.is_icmp4_reply(b"\x45" + b"\x00" * 20) is False
    assert packets.is_icmp4_reply(b"") is False


def test_is_icmp4_reply_false_non_ipv4():
    pkt = bytearray(_build_icmp4_packet(0))
    pkt[0] = 0x65  # version 6 nibble
    assert packets.is_icmp4_reply(bytes(pkt)) is False


def test_is_icmp4_reply_false_non_icmp():
    pkt = bytearray(_build_icmp4_packet(0))
    pkt[9] = 6  # protocol TCP, not ICMP
    assert packets.is_icmp4_reply(bytes(pkt)) is False


# session_secret_hash


def test_session_secret_hash_known_values():
    for secret in ("hello", "AAAA", "deadbeef==", ""):
        expected = base64.standard_b64encode(hashlib.sha256(secret.encode()).digest()).decode()
        assert packets.session_secret_hash(secret) == expected


def test_session_secret_hash_is_deterministic():
    s = "some-base64-session-secret-string"
    assert packets.session_secret_hash(s) == packets.session_secret_hash(s)


def test_session_secret_hash_format():
    out = packets.session_secret_hash("x")
    # base64 of a 32-byte digest -> 44 chars ending in a single '=' pad.
    assert len(out) == 44
    assert out.endswith("=")
    # Round-trips back to a 32-byte SHA-256 digest.
    assert len(base64.standard_b64decode(out)) == 32


# echo_payload


def test_echo_payload_exact_bytes():
    out = packets.echo_payload("HASHVALUE", 42, 3000)
    assert out == b'{"session_secret_hash":"HASHVALUE","req_id":"42","timeout":3000}'


def test_echo_payload_default_timeout():
    out = packets.echo_payload("H", 1)
    assert out == b'{"session_secret_hash":"H","req_id":"1","timeout":3000}'


def test_echo_payload_field_order():
    out = packets.echo_payload("H", 7, 1500).decode()
    assert out.index("session_secret_hash") < out.index("req_id") < out.index("timeout")


def test_echo_payload_req_id_is_string_timeout_is_number():
    out = packets.echo_payload("H", 99, 250).decode()
    assert '"req_id":"99"' in out  # quoted -> string
    assert '"timeout":250' in out  # unquoted -> number


def test_echo_payload_is_bytes():
    assert isinstance(packets.echo_payload("H", 1), bytes)


# is_echo_pong


def _build_pong(req_id, body=None):
    if body is None:
        body = ('{"req_id":"%d"}' % req_id).encode()
    return packets.ipv6_udp("fd37::1", "fd37::2", 6464, 4242, body)


def test_is_echo_pong_true():
    pkt = _build_pong(55)
    assert packets.is_echo_pong(pkt) is True


def test_is_echo_pong_true_with_matching_req_id():
    pkt = _build_pong(55)
    assert packets.is_echo_pong(pkt, req_id=55) is True


def test_is_echo_pong_false_with_mismatched_req_id():
    pkt = _build_pong(55)
    assert packets.is_echo_pong(pkt, req_id=56) is False


def test_is_echo_pong_false_no_req_id_field():
    pkt = packets.ipv6_udp("fd37::1", "fd37::2", 6464, 4242, b'{"other":"x"}')
    assert packets.is_echo_pong(pkt) is False


def test_is_echo_pong_false_too_short():
    assert packets.is_echo_pong(b"\x60" + b"\x00" * 10) is False
    assert packets.is_echo_pong(b"") is False


def test_is_echo_pong_false_non_ipv6():
    # An IPv4/ICMP packet must not register as a pong.
    pkt = packets.ipv4_icmp_echo("10.0.0.2", "10.0.0.1", 1, 1, b'{"req_id":"1"}')
    assert packets.is_echo_pong(pkt) is False


def test_is_echo_pong_false_non_udp():
    # IPv6 version but wrong next-header byte (e.g. TCP = 6).
    pkt = bytearray(_build_pong(1))
    pkt[6] = 6
    assert packets.is_echo_pong(bytes(pkt)) is False


def test_is_echo_pong_req_id_substring_safety():
    # req_id 5 must not match a body whose id is 55 (exact JSON token match).
    pkt = _build_pong(55)
    assert packets.is_echo_pong(pkt, req_id=5) is False
