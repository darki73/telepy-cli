"""Cross-platform TUN devices for Mode A (``telepy tunnel``).

Provides the Linux and macOS TUN backends behind a single common interface
(also implemented by ``WintunDevice`` on Windows), so the session layer can pump
IP packets to the OS regardless of platform:

    open()
    configure(ip, prefix, routes, mtu=, full=, endpoint_ip=, dns=)
    read_packet(timeout_ms) -> bytes | None     # one outbound IP packet (or None)
    write_packet(bytes) -> bool                  # inject an inbound IP packet
    close()

Platform mechanism: Linux uses ``/dev/net/tun`` with a ``TUNSETIFF`` ioctl in
``IFF_TUN | IFF_NO_PI`` mode (raw IP frames, no 4-byte prefix); macOS uses a
``utun`` control socket opened via ``PF_SYSTEM`` / ``SYSPROTO_CONTROL`` (its
frames carry a 4-byte address-family header that this module strips/prepends).

``open_tun(name)`` returns the right device for the platform. Linux needs root
or ``CAP_NET_ADMIN``; macOS needs root. ``full=True`` routes everything
(``0.0.0.0/0``) and adds an endpoint-exclusion /32 via the real gateway so the
encrypted WireGuard packets do not loop back into the tunnel.
"""

from __future__ import annotations

import subprocess
import sys


def open_tun(name: str = "telepy"):
    """Return the platform-appropriate TUN device for the given interface name."""
    if sys.platform == "win32":
        from .wintun import WintunDevice

        return WintunDevice(name=name)
    if sys.platform == "darwin":
        return MacosTun(name=name)
    return LinuxTun(name=name)


def _run(*args: str) -> str:
    """Run a command, returning stdout; raise ``OSError`` on non-zero exit."""
    r = subprocess.run(list(args), capture_output=True, text=True, timeout=20)
    if r.returncode != 0:
        raise OSError(f"{' '.join(args)} -> {r.returncode}: {(r.stdout + r.stderr).strip()}")
    return r.stdout


class LinuxTun:
    """Linux TUN device over ``/dev/net/tun``. Requires root or CAP_NET_ADMIN.

    Lifecycle: ``open()`` attaches the interface; ``configure()`` sets address,
    MTU, and routes with ``ip``; ``close()`` closes the fd, which removes the
    interface and its addresses/routes.
    """

    def __init__(self, name: str = "telepy") -> None:
        self.name = name[:15]  # IFNAMSIZ caps interface names at 15 chars
        self.ifname = self.name
        self._fd: int | None = None

    def open(self) -> None:
        """Open ``/dev/net/tun`` and bind the interface via the TUNSETIFF ioctl.

        Uses ``IFF_TUN | IFF_NO_PI`` so reads/writes are raw IP frames with no
        4-byte protocol-info prefix, matching the packets the engine exchanges.
        """
        import fcntl
        import os
        import struct

        TUNSETIFF = 0x400454CA
        IFF_TUN = 0x0001
        IFF_NO_PI = 0x1000  # raw IP frames, no 4-byte prefix -- matches our packets
        self._fd = os.open("/dev/net/tun", os.O_RDWR)
        ifr = struct.pack("16sH", self.name.encode(), IFF_TUN | IFF_NO_PI)
        fcntl.ioctl(self._fd, TUNSETIFF, ifr)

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
        """Assign the address/MTU and install routes via the ``ip`` command.

        In full mode an endpoint-exclusion host route (``endpoint_ip/32``) is
        pinned to the real default gateway before the default route is added
        over this interface, so the encrypted WireGuard packets bypass the
        tunnel.
        """
        _run("ip", "addr", "add", f"{ip}/{prefix}", "dev", self.ifname)
        _run("ip", "link", "set", "dev", self.ifname, "mtu", str(mtu), "up")
        if full and endpoint_ip:
            gw, dev = _linux_default_route()
            if gw and dev:
                try:
                    _run("ip", "route", "add", f"{endpoint_ip}/32", "via", gw, "dev", dev)
                except OSError:
                    pass
        for r in ["0.0.0.0/0"] if full else list(routes):
            _run("ip", "route", "add", r, "dev", self.ifname)

    def read_packet(self, timeout_ms: int = 250) -> bytes | None:
        """Return one outbound IP packet, or None on timeout/read error."""
        import os
        import select

        r, _, _ = select.select([self._fd], [], [], timeout_ms / 1000.0)
        if not r:
            return None
        try:
            return os.read(self._fd, 65535)
        except OSError:
            return None

    def write_packet(self, data: bytes) -> bool:
        """Inject one inbound IP packet to the OS. False on write error."""
        import os

        try:
            os.write(self._fd, data)
            return True
        except OSError:
            return False

    def close(self) -> None:
        """Close the TUN fd; the interface and its addresses/routes disappear."""
        import os

        if self._fd is not None:
            try:
                os.close(self._fd)  # interface + its addr/routes disappear with the fd
            except OSError:
                pass
            self._fd = None


def _linux_default_route() -> tuple[str | None, str | None]:
    """Return ``(gateway, dev)`` of the current default route for full-tunnel
    endpoint exclusion, or ``(None, None)`` if it cannot be determined."""
    try:
        parts = _run("ip", "route", "show", "default").split()
        gw = parts[parts.index("via") + 1] if "via" in parts else None
        dev = parts[parts.index("dev") + 1] if "dev" in parts else None
        return gw, dev
    except Exception:
        return None, None


class MacosTun:
    """macOS TUN device over a ``utun`` control socket. Requires root.

    Experimental. The utun interface name is assigned by the kernel at open
    time. Packets on the socket carry a 4-byte address-family header that is
    stripped on read and prepended on write.
    """

    def __init__(self, name: str = "telepy") -> None:
        self.requested = name
        self.ifname: str | None = None
        self._s = None

    def open(self) -> None:
        """Open a utun control socket and claim the first free unit.

        Uses a ``PF_SYSTEM`` / ``SYSPROTO_CONTROL`` socket: the ``CTLIOCGINFO``
        ioctl resolves the ``com.apple.net.utun_control`` control id, then we
        connect to successive units until one is free, and read the
        kernel-assigned interface name from ``UTUN_OPT_IFNAME``.
        """
        import fcntl
        import socket
        import struct

        PF_SYSTEM = 32
        SYSPROTO_CONTROL = 2
        UTUN_OPT_IFNAME = 2
        CTLIOCGINFO = 0xC0644E03
        s = socket.socket(PF_SYSTEM, socket.SOCK_DGRAM, SYSPROTO_CONTROL)
        info = struct.pack("<I96s", 0, b"com.apple.net.utun_control")
        info = fcntl.ioctl(s, CTLIOCGINFO, info)
        ctl_id = struct.unpack("<I96s", info)[0]
        for unit in range(32):
            try:
                s.connect((ctl_id, unit + 1))
                break
            except OSError:
                continue
        else:
            raise OSError("no free utun unit")
        name = s.getsockopt(SYSPROTO_CONTROL, UTUN_OPT_IFNAME, 64)
        self.ifname = name.split(b"\x00")[0].decode()
        self._s = s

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
        """Assign the address/MTU with ``ifconfig`` and install routes.

        In full mode an endpoint-exclusion host route is pinned to the real
        gateway, then ``0.0.0.0/0`` is covered by two half routes
        (``0.0.0.0/1`` and ``128.0.0.0/1``) over this interface so it wins over
        the existing default route without replacing it.
        """
        _run("ifconfig", self.ifname, ip, ip, "mtu", str(mtu), "up")
        if full and endpoint_ip:
            gw = _macos_default_gw()
            if gw:
                try:
                    _run("route", "add", "-host", endpoint_ip, gw)
                except OSError:
                    pass
            _run("route", "add", "-net", "0.0.0.0/1", "-interface", self.ifname)
            _run("route", "add", "-net", "128.0.0.0/1", "-interface", self.ifname)
        else:
            for r in routes:
                _run("route", "add", "-net", r, "-interface", self.ifname)

    def read_packet(self, timeout_ms: int = 250) -> bytes | None:
        """Return one outbound IP packet (4-byte AF header stripped), or None."""
        import select

        r, _, _ = select.select([self._s], [], [], timeout_ms / 1000.0)
        if not r:
            return None
        data = self._s.recv(65535)
        return data[4:] if len(data) > 4 else None  # strip 4-byte address-family header

    def write_packet(self, data: bytes) -> bool:
        """Inject one inbound IP packet, prepending the 4-byte AF header."""
        import struct

        af = 2 if (data and (data[0] >> 4) == 4) else 30  # AF_INET / AF_INET6
        try:
            self._s.send(struct.pack(">I", af) + data)
            return True
        except OSError:
            return False

    def close(self) -> None:
        """Close the utun control socket; the interface goes away with it."""
        if self._s:
            self._s.close()
            self._s = None


def _macos_default_gw() -> str | None:
    """Return the current default-route gateway for full-tunnel endpoint
    exclusion, or None if it cannot be determined."""
    try:
        for ln in _run("route", "-n", "get", "default").splitlines():
            if "gateway:" in ln:
                return ln.split(":", 1)[1].strip()
    except Exception:
        pass
    return None
