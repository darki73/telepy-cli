"""CompositeSignaling - implements the full `TeleportSignaling` port by routing
each operation to the right transport: `access-request` over the MQTT console
tunnel, `GET_ICE_CONFIGURATION`/`CONNECT` over the cloud HTTPS API.
"""

from __future__ import annotations

from ...domain.models import (
    AccessGrant,
    ClientConnectInfo,
    ClientIdentity,
    ConnectResult,
    Console,
    IceServer,
)
from .cloud import CloudTeleportApi
from .mqtt import MqttSignaling


class CompositeSignaling:
    """Driven adapter implementing the full `TeleportSignaling` port.

    Fans each port operation out to the transport that serves it: `access-request`
    to the MQTT console tunnel, `GET_ICE_CONFIGURATION`/`CONNECT` to the cloud
    HTTPS API. Owns the lifecycle of both delegates.
    """

    def __init__(self, tunnel: MqttSignaling, cloud: CloudTeleportApi) -> None:
        self._tunnel = tunnel
        self._cloud = cloud

    def open(self) -> None:
        """Open the MQTT tunnel (the cloud adapter is connectionless)."""
        self._tunnel.open()

    def close(self) -> None:
        """Close both delegates, ensuring the cloud client closes even on error."""
        try:
            self._tunnel.close()
        finally:
            self._cloud.close()

    def access_request(self, console: Console, identity: ClientIdentity) -> AccessGrant:
        """Obtain an access grant via the MQTT console tunnel."""
        return self._tunnel.access_request(console, identity)

    def ice_configuration(self, console: Console, grant: AccessGrant) -> list[IceServer]:
        """Fetch the ICE server list via the cloud HTTPS API."""
        return self._cloud.ice_configuration(grant)

    def connect(
        self, console: Console, grant: AccessGrant, identity: ClientIdentity, client_info: ClientConnectInfo
    ) -> ConnectResult:
        """Exchange peer info and obtain the tunnel answer via the cloud HTTPS API."""
        return self._cloud.connect(grant, identity, client_info)
