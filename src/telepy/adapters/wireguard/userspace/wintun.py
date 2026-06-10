"""Windows TUN device backed by wintun.dll via ctypes -- Mode A data plane.

Platform mechanism: WireGuard's Wintun driver presents a userspace network
adapter whose packet rings are accessed through the wintun.dll C API. This
module binds that API with ctypes, creates an adapter, assigns the teleport
client IP plus split routes (via ``netsh``), and exposes
``read_packet()``/``write_packet()`` so IP packets can be pumped between the OS
and the ``UserspaceTunnel`` engine.

Requires administrator privileges: creating the adapter and installing routes
both need elevation.

wintun.dll is located or downloaded by ``WireGuardResolver``. C API reference:
wintun.h.
"""

from __future__ import annotations

import ctypes
import subprocess
from ctypes import wintypes

from ...wireguard.tools import WireGuardResolver

_ERROR_NO_MORE_ITEMS = 259
_RING_CAPACITY = 0x400000  # 4 MiB (power of two, within wintun's allowed range)
_ADAPTER = ctypes.c_void_p
_SESSION = ctypes.c_void_p


def _load(dll_path: str) -> ctypes.WinDLL:
    """Load wintun.dll and declare argtypes/restype for every API we call.

    Declaring the ctypes signatures up front makes pointer/handle marshalling
    correct and safe on both 32- and 64-bit Python.
    """
    wt = ctypes.WinDLL(dll_path, use_last_error=True)
    wt.WintunCreateAdapter.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p]
    wt.WintunCreateAdapter.restype = _ADAPTER
    wt.WintunOpenAdapter.argtypes = [wintypes.LPCWSTR]
    wt.WintunOpenAdapter.restype = _ADAPTER
    wt.WintunCloseAdapter.argtypes = [_ADAPTER]
    wt.WintunCloseAdapter.restype = None
    wt.WintunGetAdapterLUID.argtypes = [_ADAPTER, ctypes.POINTER(ctypes.c_uint64)]
    wt.WintunGetAdapterLUID.restype = None
    wt.WintunStartSession.argtypes = [_ADAPTER, wintypes.DWORD]
    wt.WintunStartSession.restype = _SESSION
    wt.WintunEndSession.argtypes = [_SESSION]
    wt.WintunEndSession.restype = None
    wt.WintunGetReadWaitEvent.argtypes = [_SESSION]
    wt.WintunGetReadWaitEvent.restype = wintypes.HANDLE
    wt.WintunReceivePacket.argtypes = [_SESSION, ctypes.POINTER(wintypes.DWORD)]
    wt.WintunReceivePacket.restype = ctypes.POINTER(ctypes.c_ubyte)
    wt.WintunReleaseReceivePacket.argtypes = [_SESSION, ctypes.POINTER(ctypes.c_ubyte)]
    wt.WintunReleaseReceivePacket.restype = None
    wt.WintunAllocateSendPacket.argtypes = [_SESSION, wintypes.DWORD]
    wt.WintunAllocateSendPacket.restype = ctypes.POINTER(ctypes.c_ubyte)
    wt.WintunSendPacket.argtypes = [_SESSION, ctypes.POINTER(ctypes.c_ubyte)]
    wt.WintunSendPacket.restype = None
    return wt


class WintunDevice:
    """Windows TUN device implementing the common TUN interface over Wintun.

    Wraps a single Wintun adapter and session. Wintun's send/receive rings are
    safe for one reader and one writer; in this design the device-to-tunnel pump
    thread calls ``read_packet`` while the tunnel's receive path calls
    ``write_packet``.

    Lifecycle: ``open()`` creates the adapter and starts a session;
    ``configure()`` assigns the address, MTU, routes, and DNS via ``netsh``;
    ``close()`` ends the session and closes the adapter, which also tears down
    the addresses and routes attached to it. Requires admin.
    """

    def __init__(self, name: str = "telepy", dll_path: str | None = None) -> None:
        self.name = name
        r = WireGuardResolver()
        self._dll = dll_path or r.wintun_dll(beside=_maybe_wg(r))
        self._wt = _load(self._dll)
        self._k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        self._adapter: ctypes.c_void_p | None = None
        self._session: ctypes.c_void_p | None = None
        self._event: wintypes.HANDLE | None = None
        self.ifindex = 0

    def open(self) -> None:
        """Create the Wintun adapter, resolve its interface index, and start a
        packet session. Raises ``OSError`` (admin likely required) on failure.
        """
        # Drop a stale adapter of the same name left by a previous run.
        old = self._wt.WintunOpenAdapter(self.name)
        if old:
            self._wt.WintunCloseAdapter(old)
        self._adapter = self._wt.WintunCreateAdapter(self.name, "telepy", None)
        if not self._adapter:
            raise OSError(f"WintunCreateAdapter failed (err {ctypes.get_last_error()}); admin required")
        luid = ctypes.c_uint64()
        self._wt.WintunGetAdapterLUID(self._adapter, ctypes.byref(luid))
        iphlp = ctypes.WinDLL("iphlpapi.dll")
        idx = wintypes.DWORD()
        iphlp.ConvertInterfaceLuidToIndex(ctypes.byref(luid), ctypes.byref(idx))
        self.ifindex = idx.value
        self._session = self._wt.WintunStartSession(self._adapter, _RING_CAPACITY)
        if not self._session:
            raise OSError(f"WintunStartSession failed (err {ctypes.get_last_error()})")
        self._event = self._wt.WintunGetReadWaitEvent(self._session)

    def close(self) -> None:
        """End the session and close the adapter (best effort, idempotent).

        Closing the adapter also removes the addresses and routes attached to it.
        """
        if self._session:
            self._wt.WintunEndSession(self._session)
            self._session = None
        if self._adapter:
            self._wt.WintunCloseAdapter(self._adapter)
            self._adapter = None

    # ---- configuration (netsh; routes auto-removed when adapter closes) -
    def configure(
        self,
        ip: str,
        prefix: int,
        routes,
        mtu: int = 1380,
        full: bool = False,
        endpoint_ip: str | None = None,
        dns=None,
    ) -> None:
        """Assign address, MTU, routes, and DNS to the adapter via ``netsh``.

        In split mode each prefix in ``routes`` is bound to this interface. In
        full mode (``full=True`` with ``endpoint_ip``) a host route to the
        WireGuard endpoint is first pinned to the real default gateway so the
        encrypted packets bypass the tunnel, then a default route
        (``0.0.0.0/0``) is added over this interface.
        """
        mask = _prefix_to_mask(prefix)
        self._netsh(
            "interface",
            "ipv4",
            "set",
            "address",
            f"name={self.ifindex}",
            "source=static",
            f"address={ip}",
            f"mask={mask}",
        )
        self._netsh("interface", "ipv4", "set", "subinterface", str(self.ifindex), f"mtu={mtu}", "store=active")
        if full and endpoint_ip:
            gw, oif = _win_default_route()
            if gw and oif:  # endpoint exclusion: route WG packets out the real gateway
                try:
                    self._netsh(
                        "interface",
                        "ipv4",
                        "add",
                        "route",
                        f"prefix={endpoint_ip}/32",
                        f"interface={oif}",
                        f"nexthop={gw}",
                        "store=active",
                    )
                except OSError:
                    pass
            routes = ["0.0.0.0/0"]
        for r in routes:
            extra = ("metric=1",) if r == "0.0.0.0/0" else ()
            self._netsh(
                "interface", "ipv4", "add", "route", f"prefix={r}", f"interface={self.ifindex}", *extra, "store=active"
            )
        if dns:
            try:
                self._netsh(
                    "interface", "ipv4", "set", "dnsservers", f"name={self.ifindex}", "static", dns[0], "primary"
                )
            except OSError:
                pass

    def _netsh(self, *args: str) -> None:
        """Run a ``netsh`` command, raising ``OSError`` on a non-zero exit."""
        r = subprocess.run(["netsh", *args], capture_output=True, text=True, timeout=20)
        if r.returncode != 0:
            raise OSError(f"netsh {' '.join(args)} -> {r.returncode}: {(r.stdout + r.stderr).strip()}")

    def read_packet(self, timeout_ms: int = 250) -> bytes | None:
        """Return one outbound IP packet from the OS, or None on timeout.

        When the receive ring is empty it waits up to ``timeout_ms`` on Wintun's
        read event before returning None. Raises ``OSError`` on a real failure.
        """
        size = wintypes.DWORD()
        ptr = self._wt.WintunReceivePacket(self._session, ctypes.byref(size))
        if ptr:
            data = ctypes.string_at(ptr, size.value)
            self._wt.WintunReleaseReceivePacket(self._session, ptr)
            return data
        err = ctypes.get_last_error()
        if err == _ERROR_NO_MORE_ITEMS:
            self._k32.WaitForSingleObject(self._event, timeout_ms)
            return None
        raise OSError(f"WintunReceivePacket failed (err {err})")

    def write_packet(self, data: bytes) -> bool:
        """Inject an inbound IP packet to the OS. False if the ring is full."""
        ptr = self._wt.WintunAllocateSendPacket(self._session, len(data))
        if not ptr:
            return False
        ctypes.memmove(ptr, data, len(data))
        self._wt.WintunSendPacket(self._session, ptr)
        return True


def _maybe_wg(r: WireGuardResolver) -> str | None:
    """Path to the installed WireGuard executable, if any (to borrow the
    wintun.dll shipped beside it). Returns None when it cannot be resolved."""
    try:
        return r.wireguard_exe()
    except Exception:
        return None


def _win_default_route() -> tuple[str | None, str | None]:
    """Return ``(gateway, ifIndex)`` of the current default route.

    Used to pin the WireGuard endpoint-exclusion host route to the real uplink
    in full-tunnel mode. Returns ``(None, None)`` if it cannot be determined.
    """
    try:
        out = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "$r=Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue "
                "| Sort-Object RouteMetric | Select-Object -First 1; "
                'if($r){"$($r.NextHop) $($r.ifIndex)"}',
            ],
            capture_output=True,
            text=True,
            timeout=20,
        ).stdout.strip()
        if out:
            gw, idx = out.split()
            return gw, idx
    except Exception:
        pass
    return None, None


def _prefix_to_mask(prefix: int) -> str:
    """Convert an IPv4 CIDR prefix length to a dotted-decimal netmask."""
    bits = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    return f"{(bits >> 24) & 0xFF}.{(bits >> 16) & 0xFF}.{(bits >> 8) & 0xFF}.{bits & 0xFF}"
