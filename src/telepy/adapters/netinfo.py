"""Local and public network introspection for split-tunnel routing decisions.

Architectural role: a small adapter providing the network facts the application
layer needs to route safely. Two jobs:
  - Public-IP detection (`fetch_public_ip`) tells which site the client is
    currently behind, so the tunnel can decide whether the remote console is
    actually local (no tunnel needed) or remote.
  - Local-subnet collision detection (`local_ipv4s`, `colliding_locals`,
    `collides`) ensures a routed remote CIDR does not overlap the machine's own
    networks, which would hijack local traffic.
"""

from __future__ import annotations

import ipaddress
import socket

GEO_URL = "https://geo.svc.ui.com/geo"  # first-party; returns {"address": <public ip>, ...}


def fetch_public_ip() -> str:
    """Resolve this host's public IP via the vendor's first-party geo service.

    Uses the vendor endpoint (no third party, no auth) so detection works on the
    same network plane as the rest of the client.

    Returns:
        The public IPv4 as a string, or "" if the lookup fails for any reason.
    """
    import httpx

    try:
        return httpx.get(GEO_URL, timeout=10).raise_for_status().json().get("address", "")
    except Exception:
        return ""


def local_ipv4s() -> list[str]:
    """Enumerate this host's non-loopback IPv4 addresses.

    Combines hostname resolution with the address chosen for an outbound UDP
    route, then drops loopback. The UDP `connect` sends no packets; it only
    forces the OS to pick the egress interface.

    Returns:
        Sorted list of local IPv4 address strings (loopback excluded).
    """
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


def colliding_locals(cidr: str, local_ips: list[str]) -> list[str]:
    """Local IPs that fall inside `cidr` (i.e., routing it would hijack them)."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return []
    return [ip for ip in local_ips if ipaddress.ip_address(ip) in net]


def collides(cidr: str, local_ips: list[str]) -> bool:
    """Return True if any local IP falls inside `cidr` (routing it is unsafe)."""
    return bool(colliding_locals(cidr, local_ips))
