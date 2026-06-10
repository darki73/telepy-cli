"""Composition root: wire concrete adapters to application ports.

Architectural role: the single place that knows about concrete adapters and the
host platform. :func:`build_container` performs dependency injection - each port
is built lazily with a sensible default, and any port can be overridden by
passing it as a keyword argument (for testing, extension, or alternate
transports). The assembled :class:`Container` then hands ready-wired use cases to
the facade. Adapter imports are deferred into the functions that need them so the
top-level package stays free of optional third-party dependencies.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass

from .application.ports import (
    ConsoleDirectory,
    CredentialsProvider,
    IceAgent,
    KeyFactory,
    SshClient,
    TeleportSignaling,
    WireGuardController,
)
from .application.use_cases import EstablishSession, ListConsoles
from .domain.models import ClientIdentity
from .settings import CloudConfig, Settings


@dataclass
class Container:
    """Holds every wired port and exposes the use cases that consume them.

    Built by :func:`build_container`; treat the adapter fields as injected
    dependencies. The ``open_*`` / ``establish_session`` / ``list_consoles``
    methods are the facade-facing entry points.
    """

    settings: Settings
    cloud: CloudConfig
    credentials: CredentialsProvider
    directory: ConsoleDirectory
    signaling: TeleportSignaling
    ice_agent: IceAgent
    wireguard: WireGuardController
    ssh_client: SshClient
    key_factory: KeyFactory
    identity: ClientIdentity

    def list_consoles(self) -> ListConsoles:
        """Build the :class:`ListConsoles` use case bound to the directory port."""
        return ListConsoles(self.directory)

    def open_userspace(
        self,
        name_or_id,
        *,
        ssh_username: str | None = None,
        key_filename: str | None = None,
        password: str | None = None,
    ):
        """Mode B: bring up a no-admin userspace session (dial/ssh) to a console."""
        from .adapters.wireguard.userspace.session import UserspaceSession

        target = self.directory.resolve(name_or_id)
        return UserspaceSession.establish(
            signaling=self.signaling,
            ice_agent=self.ice_agent,
            key_factory=self.key_factory,
            identity=self.identity,
            console=target,
            ssh_username=ssh_username or self.settings.ssh_username,
            ssh_port=self.settings.ssh_port,
            key_filename=key_filename or self.settings.ssh_key,
            password=password if password is not None else self.settings.ssh_password,
        )

    def open_tunnel(self, name_or_id, *, routes, full: bool = False, mtu: int = 1380):
        """Mode A (needs admin/root): bring up a system-wide TUN to a console."""
        from .adapters.wireguard.userspace.session import TunnelSession

        target = self.directory.resolve(name_or_id)
        return TunnelSession.establish(
            signaling=self.signaling,
            ice_agent=self.ice_agent,
            key_factory=self.key_factory,
            identity=self.identity,
            console=target,
            routes=routes,
            full=full,
            mtu=mtu,
        )

    def establish_session(self) -> EstablishSession:
        """Build the :class:`EstablishSession` use case (legacy kernel-WG path)
        wired with every port and the relevant settings."""
        return EstablishSession(
            directory=self.directory,
            signaling=self.signaling,
            ice_agent=self.ice_agent,
            wireguard=self.wireguard,
            ssh_client=self.ssh_client,
            key_factory=self.key_factory,
            identity=self.identity,
            allowed_ips_overrides=self.settings.allowed_ips,
            ssh_username=self.settings.ssh_username,
            ssh_port=self.settings.ssh_port,
            keepalive=self.settings.keepalive,
        )


def _local_identity() -> ClientIdentity:
    """A stable client identity for standalone use, persisted next to the
    session cache (so the console sees a consistent client)."""
    import json
    import socket
    import uuid

    from .adapters.credentials.session_store import default_session_path

    # Name the console-visible Teleport client "Telepy-<host>" so it is distinct
    # from a real WiFiman session (which uses the bare hostname) in the UI.
    name = f"Telepy-{socket.gethostname() or 'host'}"
    path = default_session_path().parent / "identity.json"
    client_id: str | None = None
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
        client_id = d["client_id"]
        cached = str(d.get("client_name", ""))
        if cached.startswith("Telepy-"):  # keep an already-migrated name
            name = cached
    except (FileNotFoundError, KeyError, ValueError):
        pass
    ident = ClientIdentity(client_id=client_id or str(uuid.uuid4()).upper(), client_name=name)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"client_id": ident.client_id, "client_name": ident.client_name}), encoding="utf-8")
    except OSError:
        pass
    return ident


def _default_wireguard(settings: Settings) -> WireGuardController:
    """Select the platform's default WireGuard controller.

    Windows uses the ``wireguard.exe`` tunnel-service controller (with a binary
    resolver); Linux and macOS both drive ``wg-quick``.
    """
    if sys.platform == "win32":
        from .adapters.wireguard.tools import WireGuardResolver
        from .adapters.wireguard.windows import WindowsWireGuardController

        resolver = WireGuardResolver(
            wireguard_exe=settings.wireguard_exe, allow_download=settings.allow_binary_download
        )
        return WindowsWireGuardController(resolver=resolver)
    # Linux + macOS both drive wg-quick (wireguard-tools); macOS gets it via brew.
    from .adapters.wireguard.linux import LinuxWireGuardController

    return LinuxWireGuardController()


def build_container(
    settings: Settings | None = None,
    *,
    cloud: CloudConfig | None = None,
    credentials: CredentialsProvider | None = None,
    directory: ConsoleDirectory | None = None,
    signaling: TeleportSignaling | None = None,
    ice_agent: IceAgent | None = None,
    wireguard: WireGuardController | None = None,
    ssh_client: SshClient | None = None,
    key_factory: KeyFactory | None = None,
    identity: ClientIdentity | None = None,
) -> Container:
    """Assemble a :class:`Container`, building each port lazily with a default.

    Any port passed as a keyword argument is used as-is and its default is
    skipped - this is the override hook for tests and alternate transports.
    Credentials resolve in preference order (cached SSO session, then WiFiman's
    ``service.json``); the rest follow from those.
    """
    settings = settings or Settings()
    cloud = cloud or CloudConfig.fetch()

    # Credentials: a cached SSO session (standalone/distributable) is preferred;
    # WiFiman's service.json is only an opportunistic shortcut.
    from pathlib import Path

    from .adapters.credentials.session_store import SessionStore

    if credentials is None:
        if not SessionStore().load().is_empty():
            from .adapters.credentials.sso import SsoCredentialsProvider, UiSsoClient

            credentials = SsoCredentialsProvider(
                UiSsoClient(cloud.api_gateway_ui + "/create-credentials", SessionStore())
            )
        elif Path(settings.service_json).is_file():
            from .adapters.directory.service_json import ServiceJsonStore

            credentials = ServiceJsonStore(settings.service_json)
        else:
            from .domain.errors import AuthError

            raise AuthError("no credentials - run `telepy login`")

    # Directory: the cloud SD-WAN hosts list (works for any account, gives the
    # connectionId + real LAN subnets). Needs only AWS creds, which we have.
    if directory is None:
        from .adapters.directory.cloud import CloudDirectory

        directory = CloudDirectory(credentials, cloud)

    identity = identity or _local_identity()

    if signaling is None:
        from .adapters.signaling.cloud import CloudTeleportApi
        from .adapters.signaling.composite import CompositeSignaling
        from .adapters.signaling.mqtt import MqttSignaling

        creds = credentials.aws_credentials()
        tunnel = MqttSignaling(creds, cloud.iot.mqtt_host, cloud.iot.region, timeout=settings.timeout)
        cloud_api = CloudTeleportApi(creds, cloud.region, cloud.api_gateway_ui, timeout=settings.timeout)
        signaling = CompositeSignaling(tunnel, cloud_api)

    if ice_agent is None:
        from .adapters.ice.native import NativeIceAgent

        ice_agent = NativeIceAgent()

    wireguard = wireguard or _default_wireguard(settings)

    if ssh_client is None:
        from .adapters.ssh.paramiko_client import ParamikoSshClient

        ssh_client = ParamikoSshClient(key_filename=settings.ssh_key, password=settings.ssh_password)

    if key_factory is None:
        from .adapters.crypto.keys import CryptographyKeyFactory

        key_factory = CryptographyKeyFactory()

    return Container(
        settings=settings,
        cloud=cloud,
        credentials=credentials,
        directory=directory,
        signaling=signaling,
        ice_agent=ice_agent,
        wireguard=wireguard,
        ssh_client=ssh_client,
        key_factory=key_factory,
        identity=identity,
    )
