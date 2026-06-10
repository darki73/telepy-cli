"""Pure route planning for the split tunnel (application layer, no I/O).

Decides which of a target console's LAN subnets are safe to send through the
tunnel, by excluding any subnet that overlaps the site the client is physically
sitting behind (identified by matching public/WAN IP). This prevents the tunnel
from shadowing routes the host already uses on its current network.
"""

from __future__ import annotations

import ipaddress

from ..domain.models import Console


def find_home(consoles: list[Console], public_ip: str) -> Console | None:
    """Return the console whose site WAN IP matches ``public_ip``, if any.

    A match means the client is physically behind that console's site, so its
    subnets must be treated as "home" and kept off the tunnel.
    """
    if not public_ip:
        return None
    return next((c for c in consoles if c.public_ip and c.public_ip == public_ip), None)


def _nets(cidrs: tuple[str, ...]):
    """Parse CIDR strings into network objects, silently dropping malformed ones."""
    out = []
    for c in cidrs:
        try:
            out.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            pass
    return out


def safe_routes(target_subnets: tuple[str, ...], home_subnets: tuple[str, ...]) -> tuple[str, ...]:
    """Subset of ``target_subnets`` that overlaps no home subnet.

    Overlap (in either direction, hence ``overlaps``) is the disqualifier:
    routing an overlapping range would hijack traffic for the network the client
    is currently sitting on. Malformed target CIDRs are skipped. Order is
    preserved.
    """
    homes = _nets(home_subnets)
    safe = []
    for s in target_subnets:
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError:
            continue
        if not any(net.overlaps(h) for h in homes):
            safe.append(s)
    return tuple(safe)


def in_routes(ip: str, routes: tuple[str, ...]) -> bool:
    """True if ``ip`` falls within any of ``routes``; False on unparseable input."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in ipaddress.ip_network(r, strict=False) for r in routes)
