"""Shared WireGuard configuration rendering and tunnel handle.

Architectural role: adapter helper for the legacy (kernel/wg-quick) WireGuard
data path. The platform-specific controllers (`windows`, `linux`) render a
``.conf`` here and hand it to the native WireGuard tooling. Keeping the rendering
in one place guarantees both platforms emit byte-identical configuration.
"""

from __future__ import annotations

from dataclasses import dataclass

from ...domain.models import TunnelSpec


@dataclass
class WgTunnelHandle:
    """Opaque handle to a running tunnel, returned by a controller's ``up()``.

    Carries the generated interface ``name`` and the on-disk ``conf_path`` so the
    matching ``down()`` can tear the tunnel down and delete its config file.
    """

    name: str
    conf_path: str


def render_conf(spec: TunnelSpec) -> str:
    """Render a split-tunnel WireGuard ``.conf`` from a :class:`TunnelSpec`.

    Two details distinguish this from a vanilla full-tunnel config:

    * ``AllowedIPs`` is the *split set* derived from the console's LAN subnets
      (never ``0.0.0.0/0``), so only console-bound traffic enters the tunnel.
    * ``ListenPort`` reuses the ICE-punched local port, keeping the NAT mapping
      that the ICE handshake established valid for the WireGuard data path.

    Args:
        spec: Resolved tunnel parameters (keys, addresses, endpoint, routes).

    Returns:
        The complete ``.conf`` file contents as a single string.
    """
    address = f"{spec.address}/32"
    if spec.tunnel_addr6:
        address += f", {spec.tunnel_addr6}/{spec.tunnel_mask6}"  # IPv6 ULA for udp_echo
    lines = [
        "[Interface]",
        f"PrivateKey = {spec.keypair.private_key}",
        f"Address = {address}",
    ]
    if spec.listen_port:
        lines.append(f"ListenPort = {spec.listen_port}")
    if spec.dns:
        lines.append(f"DNS = {', '.join(spec.dns)}")
    lines += [
        "",
        "[Peer]",
        f"PublicKey = {spec.peer_pubkey}",
        f"Endpoint = {spec.endpoint}",
        f"AllowedIPs = {', '.join(spec.allowed_ips)}",
        f"PersistentKeepalive = {spec.keepalive}",
        "",
    ]
    return "\n".join(lines)
