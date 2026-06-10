"""Ports: the interfaces the application core depends on (driven side).

All are `typing.Protocol` so any object with the right shape plugs in - no
inheritance required. Adapters live under `telepy.adapters.*`.
"""

from __future__ import annotations

from contextlib import AbstractContextManager
from typing import Protocol, runtime_checkable

from ..domain.models import (
    AccessGrant,
    AwsCredentials,
    ClientConnectInfo,
    ClientIdentity,
    ConnectResult,
    Console,
    IceServer,
    NominatedPath,
    SshTarget,
    TunnelSpec,
    WgKeypair,
)


@runtime_checkable
class KeyFactory(Protocol):
    """Mints WireGuard keypairs for the tunnel."""

    def generate(self) -> WgKeypair: ...
    def from_private(self, private_b64: str) -> WgKeypair: ...


@runtime_checkable
class CredentialsProvider(Protocol):
    """Supplies AWS creds used to authenticate the signaling transport."""

    def aws_credentials(self) -> AwsCredentials: ...


@runtime_checkable
class ConsoleDirectory(Protocol):
    """Enumerates and resolves the consoles reachable on the account.

    ``resolve`` raises :class:`telepy.domain.errors.ConsoleNotFound` when the
    name or id matches nothing.
    """

    def list_consoles(self) -> list[Console]: ...
    def resolve(self, name_or_id: str) -> Console: ...


@runtime_checkable
class TeleportSignaling(Protocol):
    """The teleport negotiation RPCs, transport-agnostic.

    Implementations decide whether each call rides the MQTT tunnel or the cloud
    HTTPS API - callers only see the semantic operations.
    """

    def open(self) -> None: ...
    def close(self) -> None: ...
    def access_request(self, console: Console, identity: ClientIdentity) -> AccessGrant: ...
    def ice_configuration(self, console: Console, grant: AccessGrant) -> list[IceServer]: ...
    def connect(
        self,
        console: Console,
        grant: AccessGrant,
        identity: ClientIdentity,
        client_info: ClientConnectInfo,
    ) -> ConnectResult: ...


@runtime_checkable
class IceAgent(Protocol):
    """NAT traversal. `gather` opens a UDP socket and returns its local port +
    our candidates; `traverse` runs connectivity checks and nominates a path,
    keeping the socket's NAT mapping warm for WireGuard to reuse."""

    def gather(self, ice_servers: list[IceServer]) -> tuple[int, list]: ...
    def traverse(
        self,
        result: ConnectResult,
        ice_servers: list[IceServer],
        session_secret: str,
    ) -> NominatedPath: ...
    def release(self) -> None: ...


@runtime_checkable
class WireGuardController(Protocol):
    """Brings the split tunnel up and down and reaps orphaned interfaces.

    ``up`` returns an opaque :class:`TunnelHandle`; ``remove_stale`` deletes
    leftover telepy interfaces from prior runs (``keep`` names one to spare) and
    returns the names removed.
    """

    def up(self, spec: TunnelSpec) -> TunnelHandle: ...
    def down(self, handle: TunnelHandle) -> None: ...
    def remove_stale(self, keep: str | None = None) -> list[str]: ...


@runtime_checkable
class TunnelHandle(Protocol):
    """Opaque reference to a live tunnel, identified by its interface ``name``."""

    name: str


@runtime_checkable
class SshClient(Protocol):
    """Opens SSH sessions to a target reachable through the tunnel."""

    def session(self, target: SshTarget) -> AbstractContextManager[SshSession]: ...


@runtime_checkable
class SshSession(Protocol):
    """A single connected SSH session.

    ``exec`` runs one command and returns ``(exit_status, stdout, stderr)``;
    ``shell`` attaches an interactive PTY and returns its exit status.
    """

    def exec(self, command: str) -> tuple[int, str, str]: ...
    def shell(self) -> int: ...
