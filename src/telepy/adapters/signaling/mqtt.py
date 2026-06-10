"""MQTT console-tunnel adapter - the AWS IoT (SigV4 WebSocket) side of signaling.

Driven adapter implementing the `access-request` slice of the
`TeleportSignaling` port. It opens an AWS IoT Core MQTT connection over a
SigV4-signed WebSocket and tunnels an HTTP call to the console's Network API by
encoding it as a ucp4 frame (see `ucp4.py`).

Request/response is correlated by a per-call ``req_id`` carried in the MQTT
topic names:

    publish   client/{identity}/device/{console}/ucp4/{req_id}   (request)
    subscribe client/{identity}/{console}/ucp4/{req_id}           (response)

The ICE/connect RPCs live in the cloud adapter (`cloud.py`); `CompositeSignaling`
combines the two into the full `TeleportSignaling` port.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass

from awscrt import auth, mqtt
from awsiot import mqtt_connection_builder

from ...domain.errors import SignalingError
from ...domain.models import AccessGrant, AwsCredentials, ClientIdentity, Console
from . import ucp4

CONSOLE_API_BASE = "/proxy/network/v2/api/site/default/teleport"
DEFAULT_TIMEOUT = 30.0


@dataclass
class _Pending:
    """In-flight request slot: an event signalled when the response payload
    arrives on the subscribed topic."""

    event: threading.Event
    payload: bytes | None = None


class MqttSignaling:
    """Driven adapter for the MQTT console tunnel (`TeleportSignaling` port).

    Owns the AWS IoT MQTT connection and the request/response correlation over
    ucp4 topics. Construct with AWS credentials plus the IoT host/region taken
    from settings; call :meth:`open` before use and :meth:`close` when done.
    """

    def __init__(
        self,
        creds: AwsCredentials,
        mqtt_host: str,
        region: str,
        client_id: str | None = None,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self.creds = creds
        self.mqtt_host = mqtt_host
        self.region = region
        self.identity = creds.identity_id
        self.client_id = client_id or f"telepy-{uuid.uuid4()}"
        self.timeout = timeout
        self._conn: mqtt.Connection | None = None
        self._pending: dict[str, _Pending] = {}
        self._lock = threading.Lock()

    def open(self) -> None:
        """Open the SigV4-signed AWS IoT MQTT WebSocket connection.

        Raises:
            SignalingError: If the connection cannot be established.
        """
        provider = auth.AwsCredentialsProvider.new_static(
            access_key_id=self.creds.access_key_id,
            secret_access_key=self.creds.secret_key,
            session_token=self.creds.session_token,
        )
        self._conn = mqtt_connection_builder.websockets_with_default_aws_signing(
            endpoint=self.mqtt_host,
            region=self.region,
            credentials_provider=provider,
            client_id=self.client_id,
            clean_session=True,
            keep_alive_secs=30,
        )
        try:
            self._conn.connect().result(self.timeout)
        except Exception as e:
            raise SignalingError(f"AWS IoT MQTT connect failed: {e}") from e

    def close(self) -> None:
        """Disconnect the MQTT connection if open; safe to call when already closed."""
        if self._conn:
            try:
                self._conn.disconnect().result(10)
            finally:
                self._conn = None

    def _resp_topic(self, cid: str, req_id: str) -> str:
        """Topic the console publishes the ucp4 response on for ``req_id``."""
        return f"client/{self.identity}/{cid}/ucp4/{req_id}"

    def _req_topic(self, cid: str, req_id: str) -> str:
        """Topic the request ucp4 payload for ``req_id`` is published to."""
        return f"client/{self.identity}/device/{cid}/ucp4/{req_id}"

    def _request(self, cid: str, req_id: str, payload: bytes) -> bytes:
        """Publish ``payload`` and block for the correlated response payload.

        Subscribes to the response topic, publishes the request, and waits for the
        first message to arrive, cleaning up the subscription and pending slot on
        exit.

        Returns:
            The raw response payload bytes received on the response topic.

        Raises:
            SignalingError: If the transport is not open or no response arrives
                within ``timeout``.
        """
        if self._conn is None:
            raise SignalingError("signaling transport not open")
        resp_topic = self._resp_topic(cid, req_id)
        pending = _Pending(event=threading.Event())
        with self._lock:
            self._pending[req_id] = pending

        def on_msg(topic, payload, **_kw):
            with self._lock:
                p = self._pending.get(req_id)
            if p and p.payload is None:
                p.payload = bytes(payload)
                p.event.set()

        try:
            self._conn.subscribe(resp_topic, mqtt.QoS.AT_LEAST_ONCE, on_msg)[0].result(self.timeout)
            self._conn.publish(self._req_topic(cid, req_id), payload, mqtt.QoS.AT_LEAST_ONCE)[0].result(self.timeout)
            if not pending.event.wait(self.timeout):
                raise SignalingError(f"no ucp4 response on {resp_topic} within {self.timeout}s")
            return pending.payload  # type: ignore[return-value]
        finally:
            with self._lock:
                self._pending.pop(req_id, None)
            try:
                self._conn.unsubscribe(resp_topic)
            except Exception:
                pass

    def _tunnel_http(self, cid: str, method: str, path: str, body: dict) -> tuple[dict, dict]:
        """Tunnel one HTTP call over ucp4 and return ``(envelope, body)``.

        Raises:
            SignalingError: If the tunneled response carries a non-200 status.
        """
        req_id = str(uuid.uuid4())
        payload = ucp4.encode_http_request(method, path, body, req_id)
        env, resp_body = ucp4.decode_http_response(self._request(cid, req_id, payload))
        sc = env.get("statusCode")
        if sc not in (200, None):
            raise SignalingError(f"{method} {path} -> HTTP {sc}: {resp_body}")
        return env, resp_body

    def access_request(self, console: Console, identity: ClientIdentity) -> AccessGrant:
        """Request teleport access from the console and return the issued grant.

        Tunnels ``POST {CONSOLE_API_BASE}/access-request`` to the console's
        Network API over MQTT.

        Args:
            console: Target console (supplies the topic ``cid``).
            identity: Caller identity sent as ``client_id``/``client_name``.

        Returns:
            The :class:`AccessGrant` (secret + token) for subsequent cloud RPCs.

        Raises:
            SignalingError: If the response omits ``secret`` or ``token``.
        """
        _env, body = self._tunnel_http(
            console.id,
            "POST",
            f"{CONSOLE_API_BASE}/access-request",
            {"client_id": identity.client_id, "client_name": identity.client_name},
        )
        if not body.get("secret") or not body.get("token"):
            raise SignalingError(f"access-request returned unexpected body: {body}")
        return AccessGrant(secret=body["secret"], token=body["token"])
