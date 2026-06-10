"""Use cases (application layer): orchestration over ports and domain types.

Each use case wires together the driven ports (signaling, ICE, WireGuard, SSH,
keys) to carry out one end-to-end operation. They contain no I/O of their own -
all side effects go through the injected port implementations - which keeps the
Teleport workflow testable against fakes.
"""

from __future__ import annotations

import base64
import ipaddress
import secrets

from ..domain.models import (
    ClientConnectInfo,
    ClientIdentity,
    Console,
    PeerDescriptor,
    TunnelSpec,
)
from .ports import (
    ConsoleDirectory,
    IceAgent,
    KeyFactory,
    SshClient,
    TeleportSignaling,
    WireGuardController,
)
from .session import TeleportSession


class ListConsoles:
    """Use case: return every console visible to the account."""

    def __init__(self, directory: ConsoleDirectory) -> None:
        self._directory = directory

    def __call__(self) -> list[Console]:
        return self._directory.list_consoles()


def derive_allowed_ips(console: Console, overrides: dict[str, tuple[str, ...]]) -> tuple[str, ...]:
    """Split routes for a console: explicit override (by id or name) wins; else
    the console's real routable LAN subnets (from the cloud directory); else a
    /24 around its IP as a last resort."""
    if console.id in overrides:
        return overrides[console.id]
    if console.name in overrides:
        return overrides[console.name]
    if console.subnets:
        return console.subnets
    net = ipaddress.ip_network(f"{console.ip}/24", strict=False)
    return (str(net),)


class EstablishSession:
    """The full Teleport dance → a live split-tunnel session."""

    def __init__(
        self,
        directory: ConsoleDirectory,
        signaling: TeleportSignaling,
        ice_agent: IceAgent,
        wireguard: WireGuardController,
        ssh_client: SshClient,
        key_factory: KeyFactory,
        identity: ClientIdentity,
        allowed_ips_overrides: dict[str, tuple[str, ...]] | None = None,
        ssh_username: str = "root",
        ssh_port: int = 22,
        keepalive: int = 5,
    ) -> None:
        self._directory = directory
        self._signaling = signaling
        self._ice = ice_agent
        self._wireguard = wireguard
        self._ssh = ssh_client
        self._keys = key_factory
        self._identity = identity
        self._overrides = allowed_ips_overrides or {}
        self._ssh_username = ssh_username
        self._ssh_port = ssh_port
        self._keepalive = keepalive

    def __call__(
        self, name_or_id: str, routes: tuple[str, ...] | None = None, ssh_host: str | None = None
    ) -> TeleportSession:
        """Run the full Teleport negotiation and return a live session.

        Steps: resolve the console, open signaling, request access, fetch ICE
        servers, gather local candidates, exchange the CONNECT offer, traverse
        NAT to nominate a path, then raise the WireGuard tunnel reusing the
        punched port. On success, ownership of the open signaling channel passes
        to the returned :class:`TeleportSession`; on any failure the ICE socket
        and signaling are released here.

        Args:
            name_or_id: Console name or id to resolve.
            routes: Explicit split-tunnel AllowedIPs; when given, these win over
                derivation (lets the caller avoid overlapping subnets).
            ssh_host: Override for the SSH/management host; defaults to the
                console's tunnel-reachable IP.

        Returns:
            A live :class:`TeleportSession` owning the tunnel and signaling.
        """
        console = self._directory.resolve(name_or_id)
        # explicit per-invocation routes win (lets the user avoid overlapping
        # subnets, e.g. route only 10.13.0.0/24); else fall back to derivation.
        allowed_ips = tuple(routes) if routes else derive_allowed_ips(console, self._overrides)

        self._signaling.open()
        opened = True
        try:
            grant = self._signaling.access_request(console, self._identity)
            ice_servers = self._signaling.ice_configuration(console, grant)

            _local_port, candidates = self._ice.gather(ice_servers)
            keypair = self._keys.generate()
            stun_secret = base64.standard_b64encode(secrets.token_bytes(16)).decode()
            client_info = ClientConnectInfo(
                wg_pub_key=keypair.public_key,
                peer_desc=PeerDescriptor(tuple(candidates), tuple(ice_servers), is_master=False),
                stun_session_secret=stun_secret,
            )
            result = self._signaling.connect(console, grant, self._identity, client_info)
            nominated = self._ice.traverse(result, ice_servers, stun_secret)
            # free the UDP socket so WireGuard can reuse the punched port
            self._ice.release()

            spec = TunnelSpec(
                keypair=keypair,
                address=result.client_ip,
                peer_pubkey=result.server_wg_pubkey,
                endpoint=nominated.remote_endpoint,
                allowed_ips=allowed_ips,
                listen_port=nominated.local_port,
                dns=(),  # split tunnel: don't hijack DNS
                keepalive=self._keepalive,
            )
            handle = self._wireguard.up(spec)
            opened = False  # ownership of signaling passes to the session
            return TeleportSession(
                console=console,
                client_ip=result.client_ip,
                allowed_ips=allowed_ips,
                handle=handle,
                wireguard=self._wireguard,
                ssh_client=self._ssh,
                signaling=self._signaling,
                ssh_username=self._ssh_username,
                ssh_port=self._ssh_port,
                ssh_host=ssh_host,
            )
        finally:
            if opened:
                self._ice.release()
                self._signaling.close()
