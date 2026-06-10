"""Domain value objects for the Teleport client.

Pure, immutable data at the centre of the hexagonal architecture: no I/O and no
third-party dependencies. Every type here is consumed by the application layer
and populated by adapters; the domain never imports from either.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from enum import Enum


class CandidateType(str, Enum):
    """ICE candidate provenance, as carried on the signaling wire.

    ``IFACE`` is a host-local interface address, ``REFLEX`` a server-reflexive
    address discovered via STUN, and ``TURN`` a relayed address.
    """

    IFACE = "iface"
    REFLEX = "reflex"
    TURN = "turn"


@dataclass(frozen=True)
class Endpoint:
    """A transport address: a host (IPv4, IPv6, or name) and a port."""

    host: str
    port: int

    def __str__(self) -> str:
        return f"{self.host}:{self.port}"

    @classmethod
    def parse(cls, s: str) -> Endpoint:
        """Parse a ``host:port`` string into an :class:`Endpoint`.

        Bracketed IPv6 literals (``[::1]:51820``) are supported: the rightmost
        colon separates host from port, and surrounding brackets are stripped.
        """
        host, _, port = s.rpartition(":")
        return cls(host=host.strip("[]"), port=int(port))


@dataclass(frozen=True)
class Candidate:
    """A single ICE candidate offered to or received from the peer."""

    type: CandidateType
    addr: str  # "ip:port" (ip may be a bracketed IPv6 literal)

    def as_wire(self) -> dict:
        """Serialize to the signaling-protocol JSON shape."""
        return {"type": self.type.value, "addr": self.addr}


@dataclass(frozen=True)
class IceServer:
    """A STUN/TURN server entry used during NAT traversal.

    ``username`` and ``credential`` are the TURN long-term credentials; they are
    empty for plain STUN servers.
    """

    urls: tuple[str, ...]
    username: str = ""
    credential: str = ""

    def as_wire(self) -> dict:
        """Serialize to the signaling-protocol JSON shape."""
        return {"urls": list(self.urls), "username": self.username, "credential": self.credential}


@dataclass(frozen=True)
class PeerDescriptor:
    """Our side of the ICE offer: candidates, ICE servers, and the master flag.

    ``is_master`` follows the ICE controlling/controlled role; the client sends
    ``False`` so the console acts as the controlling agent.
    """

    candidates: tuple[Candidate, ...]
    ice_config: tuple[IceServer, ...] = ()
    is_master: bool = False

    def as_wire(self) -> dict:
        """Serialize to the signaling-protocol JSON shape."""
        return {
            "candidates": [c.as_wire() for c in self.candidates],
            "ice_config": [s.as_wire() for s in self.ice_config],
            "is_master": self.is_master,
        }


@dataclass(frozen=True)
class WgKeypair:
    """A WireGuard keypair, both keys base64-encoded as on the WireGuard wire."""

    private_key: str  # base64
    public_key: str  # base64


@dataclass(frozen=True)
class AccessGrant:
    """Result of the teleport access-request: the per-session secret and token.

    Both values authorize the subsequent signaling RPCs for one session and
    must not be reused across sessions.
    """

    secret: str
    token: str


@dataclass(frozen=True)
class ClientConnectInfo:
    """The client's connect payload sent in the CONNECT request.

    Bundles our WireGuard public key, our ICE offer, and the STUN session secret
    used to authenticate connectivity checks.
    """

    wg_pub_key: str
    peer_desc: PeerDescriptor
    stun_session_secret: str


@dataclass(frozen=True)
class ConnectResult:
    """CONNECT_RESPONSE: the parameters the console tells us to dial.

    Carries the server's WireGuard public key, the tunnel address assigned to
    us, the remote ICE candidates to traverse, and optional UDP-echo/tunnel
    fields used for IPv6 keepalive probing.
    """

    server_wg_pubkey: str
    client_ip: str
    dns_addrs: tuple[str, ...]
    remote_candidates: tuple[Candidate, ...]
    is_master: bool = True
    udp_echo_addr: str = ""
    udp_echo_port: int = 0
    tunnel_addr: str = ""
    tunnel_mask: int = 0


@dataclass(frozen=True)
class NominatedPath:
    """Output of ICE traversal: the punched local port + chosen remote endpoint."""

    local_port: int
    remote_endpoint: Endpoint


@dataclass(frozen=True)
class TunnelSpec:
    """Everything the WireGuard controller needs to bring up a split tunnel.

    ``allowed_ips`` deliberately lists only the routes to send through the
    tunnel (never ``0.0.0.0/0``), keeping it a split tunnel; ``dns`` is likewise
    left empty to avoid hijacking the host resolver.
    """

    keypair: WgKeypair
    address: str  # client_ip (e.g. 192.168.2.5)
    peer_pubkey: str
    endpoint: Endpoint
    allowed_ips: tuple[str, ...]  # split routes (NOT 0.0.0.0/0)
    listen_port: int = 0
    dns: tuple[str, ...] = ()
    keepalive: int = 5
    tunnel_addr6: str = ""  # IPv6 ULA on the tunnel (e.g. fd37::2) for udp_echo
    tunnel_mask6: int = 0


@dataclass(frozen=True)
class Console:
    """A UniFi console reachable over Teleport.

    ``id`` is the cloud connection identifier (also the SD-WAN host id). The
    routing-relevant fields are ``subnets`` (LAN ranges advertised as
    split-tunnel AllowedIPs) and ``public_ip`` (the site's WAN address, used to
    detect which site the client is physically behind).
    """

    id: str  # connectionId "<hex>:<num>" (== sd-wan hostId)
    name: str
    model: str = ""
    ip: str = ""  # SSH/management target (LAN gateway over teleport)
    teleport_supported: bool = True
    location: str = ""
    subnets: tuple[str, ...] = ()  # routable LAN subnets for split-tunnel AllowedIPs
    public_ip: str = ""  # site WAN/public IP (for "which site am I behind?")


@dataclass(frozen=True)
class SshTarget:
    """An SSH destination reachable once the tunnel is up."""

    host: str
    port: int = 22
    username: str = "root"


@dataclass
class AwsCredentials:
    """Temporary AWS credentials used to authenticate the signaling transport.

    Mutable because they are refreshed in place when they near expiry.
    """

    identity_id: str
    access_key_id: str
    secret_key: str
    session_token: str
    expiration_ms: int = 0

    @property
    def expired(self) -> bool:
        """True if the credentials are within 60 s of expiry (or already past).

        Credentials with no ``expiration_ms`` are treated as non-expiring. The
        60-second skew leaves room to refresh before the transport rejects them.
        """
        if not self.expiration_ms:
            return False
        return (self.expiration_ms / 1000.0) - 60 <= time.time()


@dataclass
class SsoTokens:
    """SSO bearer tokens used to obtain cloud credentials.

    Mutable so the refresh token can mint a new access token in place.
    """

    access_token: str
    refresh_token: str = ""
    expires_at: float = 0.0


@dataclass(frozen=True)
class ClientIdentity:
    """How this client announces itself to the console."""

    client_id: str
    client_name: str
