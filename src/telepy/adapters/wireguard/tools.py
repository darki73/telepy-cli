"""WireGuard binary resolver - locate (or download + cache) the tooling so the
user never has to install WireGuard manually.

Resolution order for `wireguard.exe` (Windows):
  1. explicit settings path
  2. PATH
  3. official install   C:\\Program Files\\WireGuard\\wireguard.exe
  4. WiFiman bundle     C:\\Program Files\\WiFiman Desktop\\WireGuard\\wireguard.exe
  5. telepy cache       %LOCALAPPDATA%\\telepy\\bin\\wireguard.exe
  6. download from an official source into the cache (checksum-pinned)

`wintun.dll` is fetched from the official wintun.net build zip (pinned) when not
already alongside the resolved wireguard.exe.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import sys
import zipfile
from io import BytesIO
from pathlib import Path

# Official wintun build (https://www.wintun.net/). Pin the archive hash; the
# per-arch DLL is extracted from bin/<arch>/wintun.dll. Set TELEPY_WINTUN_SHA256
# to override/verify against a hash you've confirmed.
WINTUN_URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
# Pinned from a verified download (override via env if you re-verify upstream).
WINTUN_SHA256 = os.environ.get(
    "TELEPY_WINTUN_SHA256",
    "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51",
)

# Opportunistic-only locations (never required). A WiFiman install, if present,
# happens to bundle the WireGuard tooling - we'll borrow it, but telepy does not
# depend on WiFiman being installed.
_WINDOWS_WG_LOCATIONS = (
    r"C:\Program Files\WireGuard\wireguard.exe",  # official install
    r"C:\Program Files\WiFiman Desktop\WireGuard\wireguard.exe",  # opportunistic
)


def default_cache_dir() -> Path:
    """Per-user cache directory for downloaded binaries.

    ``%LOCALAPPDATA%\\telepy\\bin`` on Windows, ``$XDG_CACHE_HOME/telepy/bin``
    (or ``~/.cache/telepy/bin``) elsewhere.
    """
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))
        return Path(base) / "telepy" / "bin"
    base = os.environ.get("XDG_CACHE_HOME", str(Path.home() / ".cache"))
    return Path(base) / "telepy" / "bin"


def _arch_dir() -> str:
    """Map the host machine architecture to the wintun archive's bin/ subdir."""
    import platform

    m = platform.machine().lower()
    return {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64", "x86": "x86", "i386": "x86"}.get(
        m, "amd64"
    )


class WireGuardResolver:
    """Locate, or download and cache, the WireGuard tooling.

    Encapsulates the binary-resolution policy so controllers depend only on a
    file path. Construct with an explicit ``wireguard_exe`` to pin a known copy,
    or set ``allow_download=False`` to disable the network fallback entirely.
    """

    def __init__(
        self, cache_dir: Path | None = None, wireguard_exe: str | None = None, allow_download: bool = True
    ) -> None:
        self.cache_dir = cache_dir or default_cache_dir()
        self.explicit = wireguard_exe
        self.allow_download = allow_download

    def wireguard_exe(self) -> str:
        """Resolve a usable ``wireguard.exe`` path (see module docstring order).

        Returns:
            Absolute path to the first existing candidate.

        Raises:
            FileNotFoundError: If no candidate exists and download is disabled
                (or, currently, always - see :meth:`_download_wireguard`).
        """
        for cand in self._wg_candidates():
            if cand and Path(cand).is_file():
                return str(cand)
        if self.allow_download:
            return self._download_wireguard()
        raise FileNotFoundError(
            "wireguard.exe not found; install WireGuard, set Settings.wireguard_exe, or allow auto-download"
        )

    def _wg_candidates(self):
        """Yield candidate ``wireguard.exe`` paths in resolution-priority order.

        Explicit setting first, then PATH, then the well-known install locations,
        then the telepy cache. Each is validated by the caller before use.
        """
        yield self.explicit
        yield shutil.which("wireguard")
        if sys.platform == "win32":
            yield from _WINDOWS_WG_LOCATIONS
            yield str(self.cache_dir / "wireguard.exe")

    def _download_wireguard(self) -> str:
        """Auto-download fallback for ``wireguard.exe`` (currently unsupported).

        Raises:
            FileNotFoundError: Always, with actionable guidance - see comment.
        """
        # WireGuard for Windows ships as an MSI (no loose exe on GitHub). Rather
        # than silently fetch an installer, fail with actionable guidance; the
        # zero-install data plane is the wireguard-go + wintun route (TODO).
        raise FileNotFoundError(
            "wireguard.exe could not be auto-downloaded (official distribution is "
            "an MSI). Install WireGuard from wireguard.com, or point "
            "Settings.wireguard_exe at an existing copy (e.g. the WiFiman bundle)."
        )

    def wintun_dll(self, beside: str | None = None) -> str:
        """Resolve ``wintun.dll``, downloading and caching it if needed.

        Args:
            beside: If given, prefer a ``wintun.dll`` already sitting next to this
                executable before consulting the cache or downloading.

        Returns:
            Absolute path to a usable ``wintun.dll``.

        Raises:
            FileNotFoundError: If not found and download is disabled.
        """
        if beside:
            local = Path(beside).parent / "wintun.dll"
            if local.is_file():
                return str(local)
        cached = self.cache_dir / "wintun.dll"
        if cached.is_file():
            return str(cached)
        if self.allow_download:
            return self._download_wintun()
        raise FileNotFoundError("wintun.dll not found and download disabled")

    def _download_wintun(self) -> str:
        """Fetch the pinned wintun archive, verify its hash, and extract the DLL.

        Downloads :data:`WINTUN_URL`, checks the SHA-256 against
        :data:`WINTUN_SHA256` (when pinned), extracts the architecture-specific
        ``wintun.dll`` into the cache, and returns its path.

        Raises:
            RuntimeError: If the archive hash does not match the pinned value.
        """
        import httpx

        self.cache_dir.mkdir(parents=True, exist_ok=True)
        data = httpx.get(WINTUN_URL, timeout=60, follow_redirects=True).raise_for_status().content
        digest = hashlib.sha256(data).hexdigest()
        if WINTUN_SHA256 and digest != WINTUN_SHA256:
            raise RuntimeError(f"wintun.zip sha256 mismatch: got {digest}, expected {WINTUN_SHA256}")
        member = f"wintun/bin/{_arch_dir()}/wintun.dll"
        with zipfile.ZipFile(BytesIO(data)) as zf:
            dll = zf.read(member)
        out = self.cache_dir / "wintun.dll"
        out.write_bytes(dll)
        if not WINTUN_SHA256:
            # surface the hash so a maintainer can pin it
            print(
                f"[telepy] downloaded wintun ({_arch_dir()}); archive sha256={digest} "
                f"(set TELEPY_WINTUN_SHA256 to pin)",
                file=sys.stderr,
            )
        return str(out)
