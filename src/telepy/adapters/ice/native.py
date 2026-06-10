"""Native ICE agent - STUN-based NAT traversal for the Teleport data plane.

Architectural role: an adapter on the ICE port. It performs the two phases of
ICE needed to stand up the WireGuard tunnel:
  - ``gather``: bind a UDP socket, enumerate host (interface) candidates, and
    learn the server-reflexive candidate via a STUN Binding request
    (RFC 5389 / RFC 8489).
  - ``traverse``: run authenticated STUN connectivity checks against the remote
    candidates and nominate a working path.

Connectivity checks are STUN Binding transactions carrying a MESSAGE-INTEGRITY
attribute (RFC 5389 S15.4) whose HMAC-SHA1 key is the per-session
``stun_session_secret`` (ASCII). Both directions are exercised: we answer the
console's checks and require a success response to our own before nominating,
yielding a bidirectional path. Probing doubles as NAT hole-punching so the
WireGuard socket can reuse the same mapping.

This whole agent is swappable (e.g. an `aioice`-backed adapter) via the port.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import socket
import struct

from ...domain.errors import IceError
from ...domain.models import (
    Candidate,
    CandidateType,
    ConnectResult,
    Endpoint,
    IceServer,
    NominatedPath,
)

_STUN_BINDING_REQUEST = 0x0001
_STUN_BINDING_SUCCESS = 0x0101
_STUN_MAGIC = 0x2112A442
_ATTR_XOR_MAPPED = 0x0020
_ATTR_MESSAGE_INTEGRITY = 0x0008


def _with_integrity(msg_type: int, txid: bytes, attrs: bytes, key: bytes) -> bytes:
    """Build a STUN message ending in a MESSAGE-INTEGRITY attribute (RFC 5389 S15.4).

    The header Length must already account for the trailing 24-byte MI attribute
    (20-byte HMAC-SHA1 + 4-byte TLV header) when the HMAC is computed, so the
    length is bumped by 24 before hashing the header+attrs."""
    length = len(attrs) + 24
    header = struct.pack(">HHI", msg_type, length, _STUN_MAGIC) + txid
    digest = hmac.new(key, header + attrs, hashlib.sha1).digest()
    return header + attrs + struct.pack(">HH", _ATTR_MESSAGE_INTEGRITY, 20) + digest


def _xor_mapped_address(ip: str, port: int) -> bytes:
    # Encode an XOR-MAPPED-ADDRESS attribute (RFC 5389 S15.2): family 0x01 (IPv4),
    # with port and address XORed against the magic cookie.
    xport = port ^ (_STUN_MAGIC >> 16)
    xaddr = bytes(b ^ m for b, m in zip(socket.inet_aton(ip), struct.pack(">I", _STUN_MAGIC)))
    val = b"\x00\x01" + struct.pack(">H", xport) + xaddr
    return struct.pack(">HH", _ATTR_XOR_MAPPED, len(val)) + val


def _binding_request_mi(key: bytes) -> tuple[bytes, bytes]:
    """Build an authenticated (MESSAGE-INTEGRITY) Binding request and its txid."""
    txid = secrets.token_bytes(12)
    return _with_integrity(_STUN_BINDING_REQUEST, txid, b"", key), txid


def _binding_response_mi(txid: bytes, ip: str, port: int, key: bytes) -> bytes:
    """Build an authenticated Binding success response echoing the peer's address."""
    return _with_integrity(_STUN_BINDING_SUCCESS, txid, _xor_mapped_address(ip, port), key)


def _stun_binding_request() -> tuple[bytes, bytes]:
    """Build a plain (unauthenticated) Binding request for reflexive discovery."""
    txid = secrets.token_bytes(12)
    msg = struct.pack(">HHI", _STUN_BINDING_REQUEST, 0, _STUN_MAGIC) + txid
    return msg, txid


def _parse_xor_mapped(data: bytes) -> Endpoint | None:
    """Extract the mapped endpoint from a STUN response.

    Walks the attribute list and returns the first XOR-MAPPED-ADDRESS (0x0020)
    or legacy MAPPED-ADDRESS (0x0001), un-XORing the former. Returns None if no
    address attribute is present.
    """
    if len(data) < 20:
        return None
    n = struct.unpack(">H", data[2:4])[0]
    i = 20
    end = 20 + n
    while i + 4 <= end:
        atype, alen = struct.unpack(">HH", data[i : i + 4])
        val = data[i + 4 : i + 4 + alen]
        if atype in (0x0020, 0x0001) and len(val) >= 8:  # XOR-MAPPED / MAPPED
            port = struct.unpack(">H", val[2:4])[0]
            if atype == 0x0020:
                port ^= _STUN_MAGIC >> 16
            ip = bytes(b ^ m for b, m in zip(val[4:8], struct.pack(">I", _STUN_MAGIC)))
            if atype == 0x0001:
                ip = val[4:8]
            return Endpoint(host=socket.inet_ntoa(ip), port=port)
        i += 4 + alen + (-alen % 4)
    return None


class NativeIceAgent:
    """ICE port implemented natively over a single UDP socket.

    Responsibilities: gather host and server-reflexive candidates, run STUN
    connectivity checks to nominate a path, and release the socket. The same
    bound local port is intended to be reused by the WireGuard data plane, so
    the agent owns the socket for the lifetime of a session.

    Security: connectivity-check messages are authenticated with the per-session
    ``stun_session_secret`` via MESSAGE-INTEGRITY; the secret is used only as an
    HMAC key and is never logged.
    """

    def __init__(self) -> None:
        self._sock: socket.socket | None = None
        self._port = 0

    def gather(self, ice_servers: list[IceServer]) -> tuple[int, list[Candidate]]:
        """Bind the UDP socket and collect host + server-reflexive candidates.

        Args:
            ice_servers: Signaled ICE servers; the first STUN URL is queried for
                the server-reflexive candidate.

        Returns:
            ``(local_port, candidates)`` - the bound port and the gathered
            candidate list (host candidates, plus a reflexive one if STUN
            answered).
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", 0))
        self._sock = sock
        self._port = sock.getsockname()[1]

        candidates: list[Candidate] = []
        for ip in _local_ipv4s():
            candidates.append(Candidate(CandidateType.IFACE, f"{ip}:{self._port}"))

        stun = _first_stun(ice_servers)
        if stun:
            reflex = self._stun_query(stun)
            if reflex:
                candidates.append(Candidate(CandidateType.REFLEX, str(reflex)))
        return self._port, candidates

    def _stun_query(self, server: Endpoint, timeout: float = 2.0) -> Endpoint | None:
        """Send one Binding request to a STUN server and parse the reflexive endpoint."""
        assert self._sock is not None
        msg, _txid = _stun_binding_request()
        self._sock.settimeout(timeout)
        try:
            self._sock.sendto(msg, (server.host, server.port))
            data, _ = self._sock.recvfrom(2048)
            return _parse_xor_mapped(data)
        except (TimeoutError, OSError):
            return None

    def traverse(self, result: ConnectResult, ice_servers: list[IceServer], session_secret: str) -> NominatedPath:
        """Run STUN connectivity checks and nominate a working remote path.

        For each advertised remote endpoint, send an authenticated Binding
        request (MESSAGE-INTEGRITY keyed by ``session_secret``) and answer the
        console's reciprocal checks. A path is nominated once both directions
        succeed: we have a success response to one of our requests and we have
        observed the console's active source. Probing also punches our NAT so
        the WireGuard data plane can reuse the mapping for that endpoint.

        Args:
            result: The connect result carrying the remote candidate list.
            ice_servers: Signaled ICE servers (reserved; reflexive discovery
                happens in `gather`).
            session_secret: Per-session ``stun_session_secret`` used as the
                HMAC-SHA1 MESSAGE-INTEGRITY key.

        Returns:
            The `NominatedPath` (local port + nominated remote endpoint).

        Raises:
            IceError: `gather` was not run first, or no candidate answered the
                connectivity checks before the deadline.
        """
        import os
        import time

        if self._sock is None:
            raise IceError("gather() must run before traverse()")
        debug = bool(os.environ.get("TELEPY_DEBUG"))
        key = session_secret.encode()  # confirmed: stun_session_secret (ascii) is the MI key

        # advertised endpoints to punch toward (reflex first; skip turn/IPv6)
        eps = [
            Endpoint.parse(c.addr)
            for c in sorted(result.remote_candidates, key=lambda c: 0 if c.type == CandidateType.REFLEX else 1)
            if c.type != CandidateType.TURN and ":" not in c.addr.rsplit(":", 1)[0]
        ]

        self._sock.settimeout(0.25)
        deadline = time.monotonic() + 10.0
        our_reqs: dict[bytes, tuple[str, int]] = {}  # txid -> ep we sent to
        confirmed: tuple[str, int] | None = None  # got success to our request
        console_src: tuple[str, int] | None = None  # where console probes us from
        rounds = 0

        while time.monotonic() < deadline:
            rounds += 1
            # 1) send our authenticated binding requests (punch + check)
            for ep in eps:
                req, txid = _binding_request_mi(key)
                our_reqs[txid] = (ep.host, ep.port)
                try:
                    self._sock.sendto(req, (ep.host, ep.port))
                except OSError:
                    pass
            if console_src:  # also probe the console's real source directly
                req, txid = _binding_request_mi(key)
                our_reqs[txid] = console_src
                try:
                    self._sock.sendto(req, console_src)
                except OSError:
                    pass

            # 2) drain: answer the console's requests, note successes to ours
            for _ in range(32):
                try:
                    data, src = self._sock.recvfrom(2048)
                except (TimeoutError, OSError):
                    break
                if len(data) < 20 or data[4:8] != struct.pack(">I", _STUN_MAGIC):
                    continue
                mtype = struct.unpack(">H", data[0:2])[0]
                txid = data[8:20]
                if mtype == _STUN_BINDING_REQUEST:
                    # console's connectivity check -> respond with success + MI
                    resp = _binding_response_mi(txid, src[0], src[1], key)
                    self._sock.sendto(resp, src)
                    console_src = src
                elif mtype == _STUN_BINDING_SUCCESS and txid in our_reqs:
                    confirmed = our_reqs[txid]

            # Nominate the console's *active source* - that's its reuseport WG
            # socket and the NAT mapping our WireGuard packets must target.
            # Require our own check to also be confirmed (bidirectional path).
            if console_src and confirmed:
                if debug:
                    print(
                        f"[ice] nominated {console_src[0]}:{console_src[1]} "
                        f"in {rounds} round(s), our path via {confirmed}"
                    )
                return NominatedPath(local_port=self._port, remote_endpoint=Endpoint(console_src[0], console_src[1]))
        raise IceError("no remote candidate answered connectivity checks")

    def release(self) -> None:
        """Close the UDP socket. Safe to call repeatedly."""
        if self._sock is not None:
            self._sock.close()
            self._sock = None


def _first_stun(servers: list[IceServer]) -> Endpoint | None:
    """Return the endpoint of the first ``stun:`` URL across the ICE servers."""
    for s in servers:
        for url in s.urls:
            if url.startswith("stun:"):
                hostport = url[len("stun:") :].split("?")[0]
                return Endpoint.parse(hostport)
    return None


def _local_ipv4s() -> list[str]:
    ips: set[str] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except socket.gaierror:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    return sorted(i for i in ips if not i.startswith("127."))
