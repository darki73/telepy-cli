"""Inner-packet helpers for the userspace data plane.

Hand-builds the raw network-layer datagrams that travel *inside* the WireGuard
tunnel - there is no kernel IP stack on this path, so every header is assembled
and checksummed here:

  * IPv6 + UDP datagrams (RFC 8200 / RFC 768) - the carrier for the keepalive.
  * IPv4 + ICMP echo (RFC 791 / RFC 792) - optional liveness probes.
  * The Internet checksum (RFC 1071) shared by all of the above.

It also encodes the authenticated ``udp_echo`` keepalive. That keepalive
(reverse-engineered from a console-side packet capture) is an authenticated JSON
request/response, NOT a plain byte echo:

    -> {"session_secret_hash":"<b64>","req_id":"<n>","timeout":3000}
    <- {"req_id":"<n>"}

where ``session_secret_hash = base64(sha256(stun_session_secret_string))``. The
echo server silently drops any datagram lacking the correct hash, so emitting
one of these roughly every ~1.5s is what keeps the teleport session lease alive
(it otherwise expires after a ~30s TTL).
"""

from __future__ import annotations

import base64
import hashlib
import socket
import struct


def inet_checksum(data: bytes) -> int:
    """Standard 16-bit one's-complement Internet checksum (RFC 1071).

    Sums ``data`` as big-endian 16-bit words (zero-padding an odd final byte),
    folds the carries back in twice, and one's-complements the result. The
    RFC-mandated quirk of returning ``0xFFFF`` instead of ``0x0000`` is applied
    so a transmitted zero checksum can keep its "not computed" meaning in UDP.

    Args:
        data: The bytes to checksum, typically a pseudo-header concatenated with
            the protocol header and payload.

    Returns:
        The 16-bit checksum as an ``int``.
    """
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f">{len(data) // 2}H", data))
    s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    c = ~s & 0xFFFF
    return c if c != 0 else 0xFFFF


def ipv6_udp(src6: str, dst6: str, sport: int, dport: int, payload: bytes) -> bytes:
    """Build a raw IPv6/UDP datagram to send as an inner packet over the tunnel.

    Computes the UDP checksum over the RFC 8200 pseudo-header (src, dst, upper-
    layer length, and the 17 = UDP next-header) and emits a fixed 40-byte IPv6
    header (traffic class 0, flow label 0, hop limit 64) followed by the UDP
    datagram.

    Args:
        src6: Source IPv6 address, e.g. ``"fd37::1"`` (a ULA in the tunnel).
        dst6: Destination IPv6 address.
        sport: UDP source port.
        dport: UDP destination port.
        payload: UDP payload bytes.

    Returns:
        The complete IPv6/UDP datagram.
    """
    src = socket.inet_pton(socket.AF_INET6, src6)
    dst = socket.inet_pton(socket.AF_INET6, dst6)
    udp_len = 8 + len(payload)
    pseudo = src + dst + struct.pack(">I", udp_len) + b"\x00\x00\x00" + bytes([17])
    body = struct.pack(">HHH", sport, dport, udp_len) + b"\x00\x00" + payload
    csum = inet_checksum(pseudo + body)
    udp = struct.pack(">HHHH", sport, dport, udp_len, csum) + payload
    ipv6 = struct.pack(">IHBB", 0x60000000, udp_len, 17, 64) + src + dst
    return ipv6 + udp


def ipv4_icmp_echo(src4: str, dst4: str, ident: int, seq: int, payload: bytes) -> bytes:
    """Build a raw IPv4 ICMP echo-request (type 8) for liveness probes.

    The ICMP header is built twice: once with a zero checksum to compute the
    real value, then again with that value filled in (RFC 792 requires the
    checksum to cover the header with its own field zeroed). The same two-pass
    pattern is used for the 20-byte IPv4 header.

    Args:
        src4: Source IPv4 dotted-quad, e.g. ``"192.168.1.1"``.
        dst4: Destination IPv4 dotted-quad.
        ident: ICMP identifier (also reused as the IPv4 identification field).
        seq: ICMP sequence number.
        payload: Echo data bytes.

    Returns:
        The complete IPv4/ICMP echo-request datagram.
    """
    icmp = struct.pack(">BBHHH", 8, 0, 0, ident & 0xFFFF, seq & 0xFFFF) + payload
    icmp = struct.pack(">BBHHH", 8, 0, inet_checksum(icmp), ident & 0xFFFF, seq & 0xFFFF) + payload
    total = 20 + len(icmp)
    hdr = struct.pack(">BBHHHBBH", 0x45, 0, total, ident & 0xFFFF, 0, 64, 1, 0)
    hdr += socket.inet_aton(src4) + socket.inet_aton(dst4)
    hdr = (
        struct.pack(">BBHHHBBH", 0x45, 0, total, ident & 0xFFFF, 0, 64, 1, inet_checksum(hdr))
        + socket.inet_aton(src4)
        + socket.inet_aton(dst4)
    )
    return hdr + icmp


def is_icmp4_reply(inner: bytes) -> bool:
    """True if an inner packet is an IPv4 ICMP echo reply (type 0).

    Checks version 4, protocol 1 (ICMP) at offset 9, and an ICMP type byte of 0
    at offset 20 (assuming a 20-byte IPv4 header with no options).
    """
    return len(inner) >= 28 and (inner[0] >> 4) == 4 and inner[9] == 1 and inner[20] == 0


def session_secret_hash(stun_session_secret: str) -> str:
    """Derive the keepalive auth token: ``base64(sha256(stun_session_secret))``.

    The echo server authenticates each request by this hash. The input must be
    the exact base64 ``stun_session_secret`` STRING as sent in the CONNECT
    message; hashing its raw decoded bytes instead does NOT produce an accepted
    token (confirmed empirically against the live server).

    Args:
        stun_session_secret: The base64 session-secret string from CONNECT.

    Returns:
        The base64-encoded SHA-256 digest, ready to embed in the request JSON.
    """
    digest = hashlib.sha256(stun_session_secret.encode()).digest()
    return base64.standard_b64encode(digest).decode()


def echo_payload(secret_hash: str, req_id: int, timeout_ms: int = 3000) -> bytes:
    """Encode a ``udp_echo`` request JSON body.

    The field order is fixed to match the captured client byte-for-byte; the
    server is tolerant of order in practice, but matching it keeps the request
    indistinguishable from the official client.

    Args:
        secret_hash: The token from :func:`session_secret_hash`.
        req_id: Monotonic request id echoed back in the response.
        timeout_ms: Server-side echo timeout hint in milliseconds.

    Returns:
        The UTF-8 encoded JSON request body (UDP payload).
    """
    return ('{"session_secret_hash":"%s","req_id":"%d","timeout":%d}' % (secret_hash, req_id, timeout_ms)).encode()


def is_echo_pong(inner: bytes, req_id: int | None = None) -> bool:
    """True if an inner packet is an IPv6/UDP ``udp_echo`` pong.

    Verifies IPv6 (version 6) with a UDP next-header (17) at offset 6, then
    looks past the 40-byte IPv6 header and 8-byte UDP header (offset 48) for the
    ``"req_id"`` JSON field.

    Args:
        inner: The decrypted inner packet.
        req_id: If given, also require the body to carry this exact request id.

    Returns:
        Whether the packet is a matching keepalive response.
    """
    if len(inner) < 49 or (inner[0] >> 4) != 6 or inner[6] != 17:
        return False
    body = inner[48:]
    if b'"req_id"' not in body:
        return False
    return req_id is None or ('"req_id":"%d"' % req_id).encode() in body
