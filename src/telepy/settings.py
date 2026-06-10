"""Infrastructure configuration: cloud endpoints, filesystem paths, and the
user-tunable :class:`Settings`.

Architectural role: composition-layer configuration (not domain). :class:`CloudConfig`
fetches and caches the UniFi cloud-access endpoint set; :class:`Settings` holds
the per-run knobs the CLI and facade pass into the composition root. Endpoint
facts derive from ``cloudAccessConfig.json`` and protocol reconnaissance.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import httpx

CLOUD_ACCESS_CONFIG_URL = "https://config.ubnt.com/cloudAccessConfig.json"
SSO_SELF_URL = "https://sso.ui.com/api/sso/v1/user/self"

DEFAULT_SERVICE_JSON = Path(os.environ.get("WIFIMAN_SERVICE_JSON", r"C:\Program Files\WiFiman Desktop\service.json"))


def _cloud_cache_path() -> Path:
    """On-disk path for the cached ``cloudAccessConfig.json`` (per-user cache)."""
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))
        return Path(base) / "telepy" / "cloud.json"
    base = os.environ.get("XDG_CACHE_HOME", str(Path.home() / ".cache"))
    return Path(base) / "telepy" / "cloud.json"


@dataclass(frozen=True)
class IotConfig:
    """AWS IoT signaling parameters extracted from the cloud-access config."""

    region: str
    account_id: str
    mqtt_host: str
    creds_provider: str
    device_role: str


@dataclass(frozen=True)
class CloudConfig:
    """Resolved UniFi cloud-access endpoints used to bootstrap a session."""

    region: str
    iot: IotConfig
    api_gateway_ui: str
    api_gateway: str

    @classmethod
    def fetch(cls, client: httpx.Client | None = None) -> CloudConfig:
        """Return the cloud-access config, preferring a fresh on-disk cache.

        Serves a cache younger than a day without any network call; otherwise
        fetches (retrying up to three times) and rewrites the cache. A stale
        cache is used as a last resort before raising.

        Args:
            client: Optional shared ``httpx.Client``; one is created and closed
                internally when omitted.

        Returns:
            The parsed :class:`CloudConfig`.

        Raises:
            RuntimeError: If the fetch fails and no cache is available.
        """
        import json
        import time as _time

        import httpx

        # cloudAccessConfig is effectively static - cache it so a network blip
        # on startup doesn't abort, and refetch at most daily.
        cache = _cloud_cache_path()
        try:
            if cache.is_file() and (_time.time() - cache.stat().st_mtime) < 86400:
                data = json.loads(cache.read_text(encoding="utf-8"))
                return cls._parse(data)
        except Exception:
            pass

        owned = client is None
        client = client or httpx.Client(timeout=httpx.Timeout(30.0, connect=10.0))
        last = None
        try:
            for attempt in range(3):
                try:
                    data = client.get(CLOUD_ACCESS_CONFIG_URL).raise_for_status().json()
                    try:
                        cache.parent.mkdir(parents=True, exist_ok=True)
                        cache.write_text(json.dumps(data), encoding="utf-8")
                    except Exception:
                        pass
                    return cls._parse(data)
                except httpx.HTTPError as e:
                    last = e
                    _time.sleep(1.5 * (attempt + 1))
        finally:
            if owned:
                client.close()
        # last resort: a stale cache beats failing
        if cache.is_file():
            return cls._parse(json.loads(cache.read_text(encoding="utf-8")))
        raise RuntimeError(f"could not fetch cloudAccessConfig after retries: {last}")

    @classmethod
    def _parse(cls, data: dict) -> CloudConfig:
        """Map a raw ``cloudAccessConfig.json`` dict into a :class:`CloudConfig`."""
        ca = data["unifiCloudAccess"]
        iot = ca["iot"]
        return cls(
            region=ca["region"],
            iot=IotConfig(
                region=iot["region"],
                account_id=ca["accountId"],
                mqtt_host=iot["host"],
                creds_provider=iot["credentialsProvider"],
                device_role=iot["deviceRole"],
            ),
            api_gateway_ui=ca["apiGatewayUI"]["url"],
            api_gateway=ca["apiGateway"]["url"],
        )


@dataclass
class Settings:
    """User-tunable knobs for a telepy run, consumed by the composition root.

    Covers the credentials source, SSH defaults, tunnel timing, and WireGuard
    binary resolution. The CLI populates this from flags and prompts; library
    callers may construct it directly.
    """

    service_json: Path = DEFAULT_SERVICE_JSON
    # Per-console split routes. If a console isn't listed, telepy derives a /24
    # from the console's LAN IP. Override to widen/narrow.
    allowed_ips: dict[str, tuple[str, ...]] = field(default_factory=dict)
    ssh_username: str = "root"
    ssh_port: int = 22
    ssh_key: str | None = None
    ssh_password: str | None = None
    keepalive: int = 5
    timeout: float = 30.0
    # WireGuard tooling: explicit path, or None to auto-resolve/download+cache
    wireguard_exe: str | None = None
    allow_binary_download: bool = True
