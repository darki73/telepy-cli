"""ConsoleDirectory + CredentialsProvider backed by WiFiman's service.json.

This is the bootstrap source: WiFiman refreshes AWS creds + the console list
into service.json while it runs. Swappable later for a cloud/SSO adapter.
"""

from __future__ import annotations

import json
from pathlib import Path

from ...domain.errors import AuthError, ConsoleNotFound
from ...domain.models import AwsCredentials, ClientIdentity, Console

_TELEPORT_SUPPORTED = "console.teleport.supported"


class ServiceJsonStore:
    """Shared reader for service.json; backs both directory + credentials ports."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._data: dict | None = None

    def _load(self) -> dict:
        """Return the parsed service.json, reading and caching it on first access.

        Raises:
            AuthError: If the file does not exist at ``self.path``.
        """
        if self._data is None:
            try:
                self._data = json.loads(self.path.read_text(encoding="utf-8"))
            except FileNotFoundError as e:
                raise AuthError(f"service.json not found at {self.path}") from e
        return self._data

    def reload(self) -> None:
        """Drop the cached contents so the next access re-reads from disk."""
        self._data = None

    def aws_credentials(self) -> AwsCredentials:
        """Return the current AWS credentials, re-reading the file first.

        Raises:
            AuthError: If no AWS credentials are present in service.json.
        """
        self.reload()  # always pick up freshly-refreshed creds
        creds = self._load().get("AWS", {}).get("Creds")
        if not creds:
            raise AuthError("no AWS creds in service.json (is WiFiman signed in?)")
        return AwsCredentials(
            identity_id=creds["identityId"],
            access_key_id=creds["accessKeyId"],
            secret_key=creds["secretKey"],
            session_token=creds["sessionToken"],
            expiration_ms=int(creds.get("expiration", 0)),
        )

    def client_identity(self) -> ClientIdentity:
        """Return the caller identity, defaulting id/name to ``"telepy"``."""
        data = self._load()
        return ClientIdentity(
            client_id=data.get("clientId", "telepy"),
            client_name=data.get("clientName", "telepy"),
        )

    def list_consoles(self) -> list[Console]:
        """Return every connection in service.json that carries a console record."""
        out: list[Console] = []
        for cid, conn in self._load().get("connections", {}).items():
            c = conn.get("console")
            if not c:
                continue
            out.append(
                Console(
                    id=cid,
                    name=c.get("name", cid),
                    model=c.get("model", ""),
                    ip=c.get("ip", ""),
                    teleport_supported=c.get("teleport") == _TELEPORT_SUPPORTED,
                    location=c.get("location", {}).get("text", ""),
                )
            )
        return out

    def resolve(self, name_or_id: str) -> Console:
        """Resolve a console by exact id or case-insensitive name.

        Raises:
            ConsoleNotFound: If no console matches ``name_or_id``.
        """
        consoles = self.list_consoles()
        for c in consoles:
            if c.id == name_or_id or c.name.lower() == name_or_id.lower():
                return c
        raise ConsoleNotFound(name_or_id, [c.name for c in consoles])
