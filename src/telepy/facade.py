"""Public Python API facade.

Architectural role: a thin, dependency-light entry point over the composition
root. :class:`Telepy` wires a :class:`Container` (using defaults unless overrides
are supplied) and exposes a small surface for the two data-path modes plus
console listing and route planning. The same methods back the CLI.

Example::

    from telepy import Telepy
    tp = Telepy()
    for c in tp.list_consoles():
        print(c.name)
    with tp.connect("My Console") as s:
        rc, out, err = s.exec("uptime")
"""

from __future__ import annotations

from .application.session import TeleportSession
from .composition import Container, build_container
from .domain.models import Console
from .settings import Settings


class Telepy:
    """High-level client over the telepy composition root.

    Construct with optional :class:`Settings`, a fully built ``container``, or
    keyword ``port_overrides`` forwarded to :func:`build_container` (e.g. to
    inject a fake adapter in tests).
    """

    def __init__(
        self, settings: Settings | None = None, *, container: Container | None = None, **port_overrides
    ) -> None:
        self._container = container or build_container(settings, **port_overrides)

    @property
    def container(self) -> Container:
        """The underlying dependency-injection container."""
        return self._container

    def list_consoles(self) -> list[Console]:
        """Return the consoles visible to the authenticated account."""
        return self._container.list_consoles()()

    def cleanup(self) -> list[str]:
        """Remove any leftover telepy WireGuard tunnels. Returns removed names."""
        return self._container.wireguard.remove_stale()

    def plan_routing(self, name_or_id: str) -> dict:
        """Decide which target subnets are safe to route by subtracting the
        subnets of the console we're physically behind (matched by public IP).
        Returns {target, home, public_ip, safe, excluded}."""
        from .adapters.netinfo import fetch_public_ip
        from .application.routing import find_home, safe_routes

        consoles = self.list_consoles()
        target = self._container.directory.resolve(name_or_id)
        public_ip = fetch_public_ip()
        home = find_home([c for c in consoles if c.id != target.id], public_ip)
        safe = safe_routes(target.subnets, home.subnets) if home else target.subnets
        excluded = tuple(s for s in target.subnets if s not in safe)
        return {"target": target, "home": home, "public_ip": public_ip, "safe": safe, "excluded": excluded}

    def open(
        self,
        name_or_id: str,
        *,
        username: str | None = None,
        key_filename: str | None = None,
        password: str | None = None,
    ):
        """Mode B (no admin): open a userspace session for ``dial()``/``ssh()``.

        Args:
            name_or_id: Console name or connectionId.
            username: SSH username (defaults to settings, then ``root``).
            key_filename: Path to an SSH private key (else password auth).
            password: SSH password (overrides settings when not ``None``).

        Returns:
            A userspace session usable as a context manager::

                with telepy.open("My Console") as t:
                    rc, out, err = t.ssh("uptime", host="10.13.0.1")
                    sock = t.dial("192.168.1.1", 443)   # raw TCP to the LAN
        """
        return self._container.open_userspace(
            name_or_id, ssh_username=username, key_filename=key_filename, password=password
        )

    def connect(
        self, name_or_id: str, routes: tuple[str, ...] | None = None, host: str | None = None
    ) -> TeleportSession:
        """Run the full Teleport dance; returns a live split-tunnel session
        (use as a context manager).

        routes: explicit subnets/hosts to route over WG (overrides the console's
                derived subnets - use to avoid local/remote overlap).
        host:   SSH target IP (defaults to the console's gateway).
        """
        return self._container.establish_session()(name_or_id, routes=routes, ssh_host=host)
