"""Linux/macOS WireGuard controller for the legacy (kernel) data path.

Architectural role: adapter implementing the ``WireGuardController`` port on
POSIX hosts. It drives ``wg-quick`` over a rendered ``.conf`` - the same tool
also serves macOS (installed via Homebrew). As on Windows, telepy tunnels are
named ``telepy<hex>`` so stale interfaces can be identified and reaped.
"""

from __future__ import annotations

import subprocess
import tempfile
import uuid
from pathlib import Path

from ...domain.errors import TunnelError
from ...domain.models import TunnelSpec
from .base import WgTunnelHandle, render_conf


class LinuxWireGuardController:
    """Bring split-tunnel WireGuard interfaces up and down via ``wg-quick``.

    Configs are written under ``conf_dir`` (the system temp dir by default) with
    ``0600`` permissions, since they contain the private key.
    """

    def __init__(self, wg_quick: str = "wg-quick", conf_dir: str | None = None) -> None:
        self.wg_quick = wg_quick
        self.conf_dir = Path(conf_dir) if conf_dir else Path(tempfile.gettempdir())

    def list_tunnels(self) -> list[str]:
        """Names of currently up WireGuard interfaces owned by telepy."""
        try:
            out = subprocess.run(["wg", "show", "interfaces"], capture_output=True, text=True, timeout=10).stdout
        except Exception:
            return []
        return [w for w in out.split() if w.startswith("telepy")]

    def remove_stale(self, keep: str | None = None) -> list[str]:
        """Tear down every telepy tunnel except ``keep``; return removed names.

        Prefers ``wg-quick down`` against the saved ``.conf``; if that config is
        gone, falls back to deleting the link directly with ``ip link delete``.
        """
        removed = []
        for name in self.list_tunnels():
            if name == keep:
                continue
            conf = self.conf_dir / f"{name}.conf"
            try:
                if conf.exists():
                    self._run("down", str(conf))
                else:
                    subprocess.run(["ip", "link", "delete", "dev", name], capture_output=True, timeout=10)
                removed.append(name)
                conf.unlink(missing_ok=True)
            except Exception:
                pass
        return removed

    def up(self, spec: TunnelSpec) -> WgTunnelHandle:
        """Render ``spec`` to a ``0600`` ``.conf`` and bring it up with ``wg-quick``.

        Args:
            spec: Resolved tunnel parameters to render.

        Returns:
            A :class:`WgTunnelHandle` for the running tunnel.

        Raises:
            TunnelError: If ``wg-quick up`` fails (the config is cleaned up first).
        """
        self.remove_stale()
        name = f"telepy{uuid.uuid4().hex[:8]}"
        conf_path = self.conf_dir / f"{name}.conf"
        conf_path.write_text(render_conf(spec), encoding="utf-8")
        conf_path.chmod(0o600)
        try:
            self._run("up", str(conf_path))
        except Exception:
            conf_path.unlink(missing_ok=True)
            raise
        return WgTunnelHandle(name=name, conf_path=str(conf_path))

    def down(self, handle: WgTunnelHandle) -> None:
        """Bring the tunnel down with ``wg-quick`` and delete its ``.conf``."""
        try:
            self._run("down", handle.conf_path)
        finally:
            Path(handle.conf_path).unlink(missing_ok=True)

    def _run(self, *args: str) -> None:
        """Invoke ``wg-quick`` with ``args``, mapping failures to TunnelError."""
        try:
            subprocess.run([self.wg_quick, *args], check=True, capture_output=True, text=True, timeout=30)
        except FileNotFoundError as e:
            raise TunnelError(f"{self.wg_quick} not found") from e
        except subprocess.CalledProcessError as e:
            raise TunnelError(f"wg-quick {args[0]} failed: {e.stderr or e.stdout}") from e
