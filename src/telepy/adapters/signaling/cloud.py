"""Cloud teleport API adapter - the SigV4 HTTPS side of signaling.

`GET_ICE_CONFIGURATION` and `CONNECT` are async RPCs against the cloud broker:
    POST  {base}/teleport            {token, payload:{request_type,...}}  -> {teleportRequestId}
    GET   {base}/teleport/{reqId}    -> {response_type:..., ...}          (poll until ready)

API Gateway IAM auth → SigV4 service "execute-api".
"""

from __future__ import annotations

import json
import time

import httpx
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

from ...domain.errors import SignalingError
from ...domain.models import (
    AccessGrant,
    AwsCredentials,
    Candidate,
    CandidateType,
    ClientConnectInfo,
    ClientIdentity,
    ConnectResult,
    IceServer,
)

_SERVICE = "execute-api"


class CloudTeleportApi:
    """Driven adapter for the cloud HTTPS RPCs of the `TeleportSignaling` port.

    Implements the `GET_ICE_CONFIGURATION` and `CONNECT` operations against the
    cloud teleport broker, authenticating every call with SigV4 (API Gateway IAM
    auth, service ``execute-api``). Each RPC is a submit-then-poll pair: a signed
    POST returns a ``teleportRequestId`` whose result is retrieved by polling a
    per-request GET until the response is ready.
    """

    def __init__(
        self, creds: AwsCredentials, region: str, base_url: str, timeout: float = 30.0, poll_interval: float = 1.0
    ) -> None:
        """Configure the adapter.

        Args:
            creds: AWS credentials used to SigV4-sign each request.
            region: AWS region for the SigV4 signature.
            base_url: Cloud teleport broker base URL; a trailing slash is stripped.
            timeout: Overall poll deadline, in seconds, per RPC.
            poll_interval: Delay between poll attempts, in seconds.
        """
        self.creds = creds
        self.region = region
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.poll_interval = poll_interval
        self._http = httpx.Client(timeout=httpx.Timeout(30.0, connect=10.0))

    def close(self) -> None:
        """Close the underlying HTTP client and release its connections."""
        self._http.close()

    def _signed(self, method: str, url: str, body: dict | None = None) -> httpx.Response:
        """Issue a SigV4-signed request, serializing ``body`` as JSON when given."""
        data = json.dumps(body) if body is not None else None
        headers = {"Content-Type": "application/json"} if data else {}
        aws = AWSRequest(method=method, url=url, data=data, headers=headers)
        SigV4Auth(
            Credentials(self.creds.access_key_id, self.creds.secret_key, self.creds.session_token),
            _SERVICE,
            self.region,
        ).add_auth(aws)
        prepared = aws.prepare()
        return self._http.request(method, url, headers=dict(prepared.headers), content=data)

    def _rpc(self, grant: AccessGrant, request_type: str, payload: dict) -> dict:
        """Submit one async RPC and return its polled result.

        Args:
            grant: Access grant supplying the per-session ``token``.
            request_type: RPC discriminator (e.g. ``"CONNECT"``).
            payload: Request-type-specific fields merged into the POST payload.

        Returns:
            The decoded response dict once the broker reports it ready.

        Raises:
            SignalingError: On a failed submit (after retries), a non-200 status,
                a missing ``teleportRequestId``, or a poll timeout.
        """
        body = {"token": grant.token, "payload": {"request_type": request_type, **payload}}
        url = f"{self.base_url}/teleport"
        r = None
        for attempt in range(3):  # cloud POST is occasionally slow; retry transients
            try:
                r = self._signed("POST", url, body)
                break
            except httpx.HTTPError as e:
                if attempt == 2:
                    raise SignalingError(f"{request_type} submit failed after retries: {e}") from e
        if r.status_code != 200:
            raise SignalingError(f"{request_type} submit -> HTTP {r.status_code}: {r.text[:200]}")
        rid = r.json().get("teleportRequestId")
        if not rid:
            raise SignalingError(f"{request_type}: no teleportRequestId in {r.text[:200]}")
        return self._poll(rid, request_type)

    def _poll(self, rid: str, request_type: str) -> dict:
        """Poll ``GET {base}/teleport/{rid}`` until a result carries ``response_type``.

        Treats 404/202/204 and transient HTTP errors as "not ready yet" and keeps
        polling; any other non-200 status is fatal.

        Raises:
            SignalingError: On a fatal status or once ``timeout`` elapses.
        """
        deadline = time.monotonic() + self.timeout
        url = f"{self.base_url}/teleport/{rid}"
        last = ""
        while time.monotonic() < deadline:
            try:
                r = self._signed("GET", url)
            except httpx.HTTPError as e:  # transient - keep polling
                last = f"http error: {e}"
                time.sleep(self.poll_interval)
                continue
            if r.status_code == 200:
                try:
                    j = r.json()
                except json.JSONDecodeError:
                    j = None
                if isinstance(j, dict) and j.get("response_type"):
                    return j
                last = r.text[:160]
            elif r.status_code not in (404, 202, 204):
                raise SignalingError(f"{request_type} poll -> HTTP {r.status_code}: {r.text[:200]}")
            time.sleep(self.poll_interval)
        raise SignalingError(f"{request_type} timed out after {self.timeout}s (last: {last})")

    def ice_configuration(self, grant: AccessGrant) -> list[IceServer]:
        """Fetch the ICE server list (STUN/TURN) for the session.

        Args:
            grant: Access grant supplying the session ``token`` and ``secret``.

        Returns:
            The configured :class:`IceServer` entries, possibly empty.
        """
        j = self._rpc(grant, "GET_ICE_CONFIGURATION", {"secret": grant.secret})
        return [
            IceServer(urls=tuple(s.get("urls", [])), username=s.get("username", ""), credential=s.get("credential", ""))
            for s in j.get("ice_configuration", [])
        ]

    def connect(self, grant: AccessGrant, identity: ClientIdentity, client_info: ClientConnectInfo) -> ConnectResult:
        """Exchange peer info with the console and return its connection answer.

        Sends the client's WireGuard public key, peer description (ICE candidates)
        and STUN session secret; the broker replies with the server's matching
        peer info and the assigned tunnel addressing.

        Args:
            grant: Access grant supplying the session ``token`` and ``secret``.
            identity: Caller identity (supplies ``client_name``).
            client_info: Local WireGuard/ICE peer description to advertise.

        Returns:
            The :class:`ConnectResult` describing the remote peer and tunnel.
        """
        j = self._rpc(
            grant,
            "CONNECT",
            {
                "secret": grant.secret,
                "client_name": identity.client_name,
                "client_info": {
                    "wg_pub_key": client_info.wg_pub_key,
                    "peer_desc": client_info.peer_desc.as_wire(),
                    "stun_session_secret": client_info.stun_session_secret,
                },
            },
        )
        si = j.get("server_info", {})
        pd = si.get("peer_desc", {})
        return ConnectResult(
            server_wg_pubkey=si.get("wg_pub_key", ""),
            client_ip=j.get("client_ip", ""),
            dns_addrs=tuple(j.get("dns_addrs", [])),
            remote_candidates=tuple(Candidate(CandidateType(c["type"]), c["addr"]) for c in pd.get("candidates", [])),
            is_master=pd.get("is_master", True),
            udp_echo_addr=si.get("udp_echo_addr", ""),
            udp_echo_port=si.get("udp_echo_port", 0),
            tunnel_addr=si.get("tunnel_addr", ""),
            tunnel_mask=si.get("tunnel_mask", 0),
        )
