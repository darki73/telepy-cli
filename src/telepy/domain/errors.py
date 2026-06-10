"""Domain error hierarchy.

The single failure vocabulary for the whole client. Living in the domain layer,
these carry no library types; adapters catch their concrete I/O exceptions and
re-raise as one of these so the application core and callers depend only on
stable, intent-revealing error types.
"""

from __future__ import annotations


class TelepyError(Exception):
    """Base for all telepy errors."""


class AuthError(TelepyError):
    """Credential acquisition / SSO / AWS failure."""


class ConsoleNotFound(TelepyError):
    """Raised when no console matches the requested name or id.

    Args:
        name_or_id: The lookup key that failed to resolve.
        available: Optional list of known console names/ids, appended to the
            message to aid the caller in correcting the request.
    """

    def __init__(self, name_or_id: str, available: list[str] | None = None):
        self.name_or_id = name_or_id
        self.available = available or []
        msg = f"console {name_or_id!r} not found"
        if self.available:
            msg += "; available: " + ", ".join(self.available)
        super().__init__(msg)


class SignalingError(TelepyError):
    """ucp4 / MQTT / cloud RPC failure."""


class IceError(TelepyError):
    """Candidate gathering or connectivity-check failure (no path nominated)."""


class TunnelError(TelepyError):
    """WireGuard bring-up / teardown failure."""


class SshError(TelepyError):
    """SSH connect / exec failure."""
