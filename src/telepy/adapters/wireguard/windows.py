"""Windows WireGuard controller for the legacy (kernel) data path.

Architectural role: adapter implementing the ``WireGuardController`` port on
Windows. It drives the official ``wireguard.exe`` tunnel service via
``/installtunnelservice`` and ``/uninstalltunnelservice`` - the same managed-
service mechanism WiFiman uses - so the OS owns the network adapter and routes.

The ``wireguard.exe`` and ``wintun.dll`` binaries are located (or downloaded and
cached) by :class:`WireGuardResolver`, so a manual WireGuard install is not
required when a usable copy is already present on the host.
"""

from __future__ import annotations

import ctypes
import re
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from ...domain.errors import TunnelError
from ...domain.models import TunnelSpec
from .base import WgTunnelHandle, render_conf
from .tools import WireGuardResolver


def _is_admin() -> bool:
    """Return True if the current process holds Administrator rights.

    Installing a tunnel service creates a network adapter and routes, which
    requires elevation; this gates ``up()`` with an actionable error otherwise.
    """
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


class WindowsWireGuardController:
    """Bring split-tunnel WireGuard interfaces up and down on Windows.

    Each tunnel is installed as a ``WireGuardTunnel$telepy<hex>`` Windows service
    from a generated ``.conf`` written under ``conf_dir``. The class also reaps
    stale telepy tunnels left behind by a prior crash so adapters never pile up.
    """

    def __init__(
        self, resolver: WireGuardResolver | None = None, wireguard_exe: str | None = None, conf_dir: str | None = None
    ) -> None:
        self.resolver = resolver or WireGuardResolver(wireguard_exe=wireguard_exe)
        self.conf_dir = Path(conf_dir) if conf_dir else Path(tempfile.gettempdir())
        self._exe: str | None = None

    @property
    def exe(self) -> str:
        """Path to ``wireguard.exe``, resolved (and cached) on first access.

        Also ensures ``wintun.dll`` is present beside the executable, downloading
        and caching it if necessary.
        """
        if self._exe is None:
            self._exe = self.resolver.wireguard_exe()
            # ensure wintun.dll sits next to it (download/cache if missing)
            self.resolver.wintun_dll(beside=self._exe)
        return self._exe

    def list_tunnels(self) -> list[str]:
        """Names of installed telepy WireGuard tunnel services."""
        try:
            out = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-Service 'WireGuardTunnel$telepy*' -ErrorAction SilentlyContinue | ForEach-Object Name",
                ],
                capture_output=True,
                text=True,
                timeout=20,
            ).stdout
        except Exception:
            return []
        return [m.group(1) for ln in out.splitlines() if (m := re.search(r"WireGuardTunnel\$(telepy\w+)", ln))]

    def remove_stale(self, keep: str | None = None) -> list[str]:
        """Uninstall every telepy tunnel service (except `keep`). Returns removed."""
        removed = []
        for name in self.list_tunnels():
            if name == keep:
                continue
            try:
                self._run("/uninstalltunnelservice", name)
                removed.append(name)
                conf = self.conf_dir / f"{name}.conf"
                conf.unlink(missing_ok=True)
            except TunnelError:
                pass
        return removed

    def up(self, spec: TunnelSpec) -> WgTunnelHandle:
        """Install and start a tunnel service for ``spec``; return its handle.

        Reaps stale tunnels first, then writes a uniquely named ``.conf`` and
        installs it, retrying up to three times on transient service failures
        (cleaning up the failed attempt each time).

        Args:
            spec: Resolved tunnel parameters to render into the ``.conf``.

        Returns:
            A :class:`WgTunnelHandle` for the running tunnel.

        Raises:
            TunnelError: If not elevated, or if the service fails to come up
                after the retries are exhausted.
        """
        if not _is_admin():
            raise TunnelError(
                "bringing up the WireGuard tunnel needs admin (creating the network "
                "adapter + routes). Run telepy from an elevated shell, or use the "
                "self-elevating helper."
            )
        self.remove_stale()  # never leave orphans accumulating
        conf_text = render_conf(spec)
        last = ""
        for _ in range(3):
            name = f"telepy{uuid.uuid4().hex[:8]}"
            conf_path = self.conf_dir / f"{name}.conf"
            conf_path.write_text(conf_text, encoding="utf-8")
            try:
                self._run("/installtunnelservice", str(conf_path))
            except TunnelError as e:
                conf_path.unlink(missing_ok=True)
                last = str(e)
                continue
            if self._wait_up(name, timeout=8):
                return WgTunnelHandle(name=name, conf_path=str(conf_path))
            # installed but the WG service didn't come up - clean up and retry
            last = self._service_state(name)
            try:
                self._run("/uninstalltunnelservice", name)
            except TunnelError:
                pass
            conf_path.unlink(missing_ok=True)
            time.sleep(1.5)
        raise TunnelError(f"WireGuard tunnel failed to come up after retries. Last state: {last}")

    @property
    def _wg(self) -> str:
        """Path to ``wg.exe`` (the CLI), which ships beside ``wireguard.exe``."""
        return str(Path(self.exe).with_name("wg.exe"))

    def _wait_up(self, name: str, timeout: float) -> bool:
        """Poll ``wg show <name>`` until the interface appears or ``timeout``."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                out = subprocess.run([self._wg, "show", name], capture_output=True, text=True, timeout=8).stdout
                if "interface:" in out:
                    return True
            except Exception:
                pass
            time.sleep(0.5)
        return False

    def _service_state(self, name: str) -> str:
        """Best-effort one-line description of a tunnel service's SCM state.

        Used purely for diagnostics in the retry/failure path.
        """
        try:
            out = subprocess.run(
                ["sc.exe", "query", f"WireGuardTunnel${name}"], capture_output=True, text=True, timeout=10
            ).stdout
            m = re.search(r"STATE\s+:\s+\d+\s+(\w+)", out)
            return f"service {name}: {m.group(1) if m else out.strip()[:120]}"
        except Exception as e:
            return f"service state unknown: {e}"

    def down(self, handle: WgTunnelHandle) -> None:
        """Uninstall the tunnel service and delete its ``.conf`` file."""
        try:
            self._run("/uninstalltunnelservice", handle.name)
        finally:
            Path(handle.conf_path).unlink(missing_ok=True)

    def _run(self, *args: str) -> None:
        """Invoke ``wireguard.exe`` with ``args``, mapping failures to TunnelError."""
        try:
            subprocess.run([self.exe, *args], check=True, capture_output=True, text=True, timeout=30)
        except FileNotFoundError as e:
            raise TunnelError(f"wireguard.exe not found: {e}") from e
        except subprocess.CalledProcessError as e:
            raise TunnelError(f"wireguard {args[0]} failed: {e.stderr or e.stdout}") from e
