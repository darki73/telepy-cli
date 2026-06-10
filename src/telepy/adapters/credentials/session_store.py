"""Persisted UI SSO session (the UBIC_AUTH cookie) for headless re-minting.

Stored in a per-user config dir with 0600 perms. The cookie is a bearer-grade
secret (a ~1-year trusted session), so treat the file like a credential.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path


def default_session_path() -> Path:
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))
        return Path(base) / "telepy" / "session.json"
    base = os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config"))
    return Path(base) / "telepy" / "session.json"


@dataclass
class SessionData:
    cookies: dict[str, str] = field(default_factory=dict)  # name -> value
    domain: str = ".ui.com"
    user: str = ""

    def is_empty(self) -> bool:
        return not self.cookies


class SessionStore:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or default_session_path()

    def load(self) -> SessionData:
        try:
            d = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return SessionData()
        return SessionData(cookies=d.get("cookies", {}), domain=d.get("domain", ".ui.com"), user=d.get("user", ""))

    def save(self, data: SessionData) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(asdict(data)), encoding="utf-8")
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def clear(self) -> None:
        self.path.unlink(missing_ok=True)
