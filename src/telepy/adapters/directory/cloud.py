"""Cloud console directory - lists consoles via the SD-WAN hosts API. Works for
any signed-in account (distributable), no WiFiman/service.json needed.

GET cloudaccess.svc.ui.com/network-cloud/v2/sd-wan/hosts?withVpnConf=true (SigV4)
→ data[].{hostId(=connectionId), hostName, connectionState, sites[].{wanIp,
networks[].{networkName, subnet, routerIp, routingAllowed}}}.
"""

from __future__ import annotations

import httpx
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

from ...application.ports import CredentialsProvider
from ...domain.errors import ConsoleNotFound, SignalingError
from ...domain.models import Console
from ...settings import CloudConfig

HOSTS_PATH = "/network-cloud/v2/sd-wan/hosts?withVpnConf=true"


class CloudDirectory:
    """Driven adapter implementing the `ConsoleDirectory` port over the cloud API.

    Lists consoles (and their routable LAN subnets) by querying the SD-WAN hosts
    endpoint with SigV4 auth. Works for any signed-in account, so it is suitable
    for distribution without a local WiFiman/service.json present.
    """

    def __init__(self, credentials: CredentialsProvider, cloud: CloudConfig) -> None:
        self._creds = credentials
        self._cloud = cloud

    def _fetch(self) -> list[dict]:
        """Fetch and return the raw ``data[]`` host records from the SD-WAN hosts API.

        Raises:
            SignalingError: On a non-200 response.
        """
        creds = self._creds.aws_credentials()
        url = self._cloud.api_gateway_ui + HOSTS_PATH
        aws = AWSRequest(method="GET", url=url)
        SigV4Auth(
            Credentials(creds.access_key_id, creds.secret_key, creds.session_token), "execute-api", self._cloud.region
        ).add_auth(aws)
        r = httpx.request("GET", url, headers=dict(aws.prepare().headers), timeout=30)
        if r.status_code != 200:
            raise SignalingError(f"sd-wan/hosts -> HTTP {r.status_code}: {r.text[:200]}")
        return r.json().get("data", [])

    @staticmethod
    def _to_console(h: dict) -> Console:
        """Map one SD-WAN host record to a :class:`Console`.

        Derives the routable LAN subnets (excluding the teleport transfer net and
        non-routing entries) and the SSH/management target IP from the host's
        first site's networks.
        """
        sites = h.get("sites") or [{}]
        site = sites[0]
        nets = site.get("networks", [])
        # routable LAN subnets (exclude the teleport transfer net + non-routing junk)
        subnets = tuple(
            n["subnet"]
            for n in nets
            if n.get("routingAllowed")
            and n.get("subnet")
            and n.get("routerIp")
            and (n.get("networkName") or "").lower() != "teleport"
        )
        # SSH/mgmt target: the "Default" network gateway, else first routable gw, else wanIp
        ssh_ip = ""
        for n in nets:
            if n.get("routerIp") and (n.get("networkName") or "").lower() == "default":
                ssh_ip = n["routerIp"]
                break
        if not ssh_ip:
            ssh_ip = next(
                (n["routerIp"] for n in nets if n.get("routerIp") and n.get("routingAllowed")), site.get("wanIp", "")
            )
        return Console(
            id=h["hostId"],
            name=h.get("hostName", h["hostId"]),
            ip=ssh_ip,
            teleport_supported=h.get("connectionState") == "CONNECTED",
            subnets=subnets,
            public_ip=site.get("publicIp") or "",
        )

    def list_consoles(self) -> list[Console]:
        """Return every host that carries a ``hostId`` as a :class:`Console`."""
        return [self._to_console(h) for h in self._fetch() if h.get("hostId")]

    def resolve(self, name_or_id: str) -> Console:
        """Resolve a console by exact id or case-insensitive name.

        Raises:
            ConsoleNotFound: If no console matches ``name_or_id``.
        """
        consoles = self.list_consoles()
        low = name_or_id.lower()
        for c in consoles:
            if c.id == name_or_id or c.name.lower() == low:
                return c
        raise ConsoleNotFound(name_or_id, [c.name for c in consoles])
