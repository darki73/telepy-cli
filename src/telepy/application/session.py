"""TeleportSession - the live-connection aggregate (application layer).

Owns the WireGuard tunnel and the signaling channel, and exposes SSH against the
now-reachable console. Use as a context manager so the tunnel and signaling are
always torn down.
"""

from __future__ import annotations

from ..domain.models import Console, SshTarget
from .ports import SshClient, TeleportSignaling, TunnelHandle, WireGuardController


class TeleportSession:
    """A live split-tunnel connection to one console.

    Holds the tunnel handle and the driven ports needed to operate on it. SSH
    helpers open a fresh session per call against ``reachable_host``. Closing is
    idempotent and tears down the tunnel before closing signaling; entering the
    context manager returns ``self`` and exiting always closes.
    """

    def __init__(
        self,
        console: Console,
        client_ip: str,
        allowed_ips: tuple[str, ...],
        handle: TunnelHandle,
        wireguard: WireGuardController,
        ssh_client: SshClient,
        signaling: TeleportSignaling,
        ssh_username: str = "root",
        ssh_port: int = 22,
        ssh_host: str | None = None,
    ) -> None:
        self.console = console
        self.client_ip = client_ip
        self.allowed_ips = allowed_ips
        self._handle = handle
        self._wireguard = wireguard
        self._ssh = ssh_client
        self._signaling = signaling
        self._ssh_username = ssh_username
        self._ssh_port = ssh_port
        self._ssh_host = ssh_host or console.ip
        self._closed = False

    @property
    def reachable_host(self) -> str:
        """The host now reachable through the tunnel (SSH/management target)."""
        return self._ssh_host

    def ssh_target(self, username: str | None = None) -> SshTarget:
        """Build the :class:`SshTarget`, defaulting to the session's user."""
        return SshTarget(host=self._ssh_host, port=self._ssh_port, username=username or self._ssh_username)

    def exec(self, command: str, username: str | None = None) -> tuple[int, str, str]:
        """Run one command over a fresh SSH session.

        Returns ``(exit_status, stdout, stderr)``.
        """
        with self._ssh.session(self.ssh_target(username)) as s:
            return s.exec(command)

    def shell(self, username: str | None = None) -> int:
        """Open an interactive SSH shell; returns its exit status."""
        with self._ssh.session(self.ssh_target(username)) as s:
            return s.shell()

    def close(self) -> None:
        """Tear down the tunnel then close signaling. Idempotent."""
        if self._closed:
            return
        self._closed = True
        try:
            self._wireguard.down(self._handle)
        finally:
            self._signaling.close()

    def __enter__(self) -> TeleportSession:
        return self

    def __exit__(self, *exc) -> None:
        self.close()
