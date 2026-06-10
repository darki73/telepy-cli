"""telepy - standalone UniFi WiFiman Teleport client (split-tunnel + SSH).

Top-level names are exposed lazily so that importing inner layers
(`telepy.domain.*`, `telepy.adapters.signaling.ucp4`) does not pull in optional
third-party deps (httpx/awscrt/paramiko). Keeps the dependency rule honest.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

__all__ = ["Settings", "Telepy"]
__version__ = "0.1.0"

if TYPE_CHECKING:
    from .facade import Telepy
    from .settings import Settings


def __getattr__(name: str):
    # PEP 562 lazy attribute access: the public names (`Telepy`, `Settings`) are
    # imported only on first use, so merely importing `telepy` - or an inner
    # module - never eagerly pulls in optional third-party dependencies.
    if name == "Telepy":
        from .facade import Telepy

        return Telepy
    if name == "Settings":
        from .settings import Settings

        return Settings
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
