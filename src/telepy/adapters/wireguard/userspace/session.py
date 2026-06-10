"""Live-connection session aggregates for the userspace WireGuard engine.

This module hosts the two ways a connection is exposed to callers:

  * ``UserspaceSession`` -- Mode B (no admin, no OS TUN). Drives a
    ``UserspaceTunnel`` plus a userspace TCP/IP stack (``UserspaceNet``) and
    exposes ``dial``/``request``/``serve_socks`` plus ``exec``/``shell`` for
    SSH (paramiko over a ``TunnelSocket``). Because nothing touches the OS
    routing table, there is no local/remote subnet overlap to manage -- targets
    are simply dialed through the tunnel.

  * ``TunnelSession`` -- Mode A (needs admin/root). Pumps the same engine to a
    real OS TUN device so any application on the machine reaches the remote LAN.

``establish_engine`` is the shared bring-up path: it runs signaling + ICE
(retrying the NAT punch), then starts a ``UserspaceTunnel`` on the punched
socket. Both session types are context managers so the tunnel is always torn
down on exit.
"""

from __future__ import annotations

import base64
import secrets
import threading

import paramiko

from ....domain.errors import IceError, SshError, TelepyError
from ....domain.models import ClientConnectInfo, Console, PeerDescriptor
from ...ssh.paramiko_client import _ParamikoSession
from .tcpip import TunnelSocket, UserspaceNet
from .tunnel import EchoConfig, UserspaceTunnel


def establish_engine(
    *, signaling, ice_agent, key_factory, identity, console: Console, attempts: int = 4, ready_timeout: float = 20.0
):
    """Bring up the tunnel engine: signaling + ICE + WireGuard handshake.

    Retries the NAT punch up to ``attempts`` times, keeps the resulting punched
    UDP socket, starts a ``UserspaceTunnel`` on it, and waits for the first
    handshake to complete.

    Args:
        signaling: signaling port; opened here and closed on failure only.
        ice_agent: ICE agent that gathers candidates and performs traversal.
        key_factory: WireGuard keypair factory.
        identity: caller identity passed to access/connect requests.
        console: the target console to connect to.
        attempts: max ICE attempts before giving up.
        ready_timeout: seconds to wait for the WireGuard handshake.

    Returns:
        A ``(started UserspaceTunnel, ConnectResult)`` tuple. The caller owns
        closing ``signaling`` on normal teardown.

    Raises:
        IceError: if ICE connectivity fails on every attempt.
        TelepyError: if the ICE agent exposes no socket or the handshake times
            out.
    """
    signaling.open()
    try:
        kp = ss = result = nominated = None
        last: Exception | None = None
        for _ in range(max(1, attempts)):
            try:
                grant = signaling.access_request(console, identity)
                ice = signaling.ice_configuration(console, grant)
                _p, cands = ice_agent.gather(ice)
                kp = key_factory.generate()
                ss = base64.standard_b64encode(secrets.token_bytes(16)).decode()
                ci = ClientConnectInfo(kp.public_key, PeerDescriptor(tuple(cands), tuple(ice), False), ss)
                result = signaling.connect(console, grant, identity, ci)
                nominated = ice_agent.traverse(result, ice, ss)
                break
            except IceError as e:  # NAT punch can miss; retry the full exchange
                last = e
        else:
            raise last or IceError("ICE connectivity failed")

        sock = getattr(ice_agent, "_sock", None)
        if sock is None:
            raise TelepyError("ICE agent did not expose a punched socket")
        ep = (nominated.remote_endpoint.host, nominated.remote_endpoint.port)
        echo = EchoConfig(
            secret=ss, dst_addr=result.udp_echo_addr, dst_port=result.udp_echo_port, src_addr=result.tunnel_addr
        )
        tunnel = UserspaceTunnel(
            sock,
            ep,
            base64.standard_b64decode(kp.private_key),
            base64.standard_b64decode(result.server_wg_pubkey),
            echo=echo,
        )
        tunnel.start()
        if not tunnel.wait_ready(ready_timeout):
            tunnel.stop()
            raise TelepyError("WireGuard handshake did not complete")
        return tunnel, result
    except Exception:
        signaling.close()
        raise


class UserspaceSession:
    """Mode B (no admin) connection aggregate over the userspace tunnel.

    Owns a started ``UserspaceTunnel`` and a userspace TCP/IP stack
    (``UserspaceNet``) and exposes high-level transports -- raw TCP ``dial``, a
    one-off HTTP(S) ``request``, a local SOCKS5 proxy via ``serve_socks``, and
    SSH ``exec``/``shell``. None of this touches the OS routing table.

    Lifecycle: construct via the ``establish`` classmethod, use as a context
    manager (or call ``close()``), which stops the net stack, the tunnel, and
    the signaling channel exactly once.
    """

    def __init__(
        self,
        console: Console,
        client_ip: str,
        tunnel: UserspaceTunnel,
        net: UserspaceNet,
        signaling,
        ssh_username: str = "root",
        ssh_port: int = 22,
        key_filename: str | None = None,
        password: str | None = None,
    ) -> None:
        self.console = console
        self.client_ip = client_ip
        self._tunnel = tunnel
        self._net = net
        self._signaling = signaling
        self._user = ssh_username
        self._port = ssh_port
        self._key = key_filename
        self._pw = password
        self._closed = False

    @classmethod
    def establish(
        cls,
        *,
        signaling,
        ice_agent,
        key_factory,
        identity,
        console: Console,
        attempts: int = 4,
        ssh_username: str = "root",
        ssh_port: int = 22,
        key_filename: str | None = None,
        password: str | None = None,
        ready_timeout: float = 20.0,
    ) -> UserspaceSession:
        """Establish a Mode B session: bring up the engine, then attach a
        userspace TCP/IP stack. On any failure the tunnel and signaling are torn
        down before re-raising. SSH defaults (user/port/key/password) are stored
        for later ``exec``/``shell`` calls.
        """
        tunnel, result = establish_engine(
            signaling=signaling,
            ice_agent=ice_agent,
            key_factory=key_factory,
            identity=identity,
            console=console,
            attempts=attempts,
            ready_timeout=ready_timeout,
        )
        try:
            net = UserspaceNet(result.client_ip, tunnel.send_inner)
            tunnel.on_inner = net.on_inner
        except Exception:
            tunnel.stop()
            signaling.close()
            raise
        return cls(
            console=console,
            client_ip=result.client_ip,
            tunnel=tunnel,
            net=net,
            signaling=signaling,
            ssh_username=ssh_username,
            ssh_port=ssh_port,
            key_filename=key_filename,
            password=password,
        )

    def dial(self, host: str, port: int, timeout: float = 15.0) -> TunnelSocket:
        """Open a raw TCP connection to ``host:port`` over the tunnel.

        Returns a socket-like ``TunnelSocket``. ``host`` must be an IP literal
        (no DNS over the tunnel).
        """
        return self._net.dial(host, port, timeout)

    def serve_socks(self, bind: str = "127.0.0.1", port: int = 1080):
        """Start a local SOCKS5 proxy that forwards through the tunnel.

        Returns the running ``Socks5Server`` (call ``.stop()`` to shut it down);
        its ``.port`` attribute holds the actually-bound port.
        """
        from .proxy import Socks5Server

        srv = Socks5Server(self.dial, bind=bind, port=port)
        srv.start()
        return srv

    def request(
        self,
        url: str,
        method: str = "GET",
        headers: dict | None = None,
        body: bytes | None = None,
        verify: bool = False,
        timeout: float = 20.0,
    ) -> tuple[int, dict, bytes]:
        """Issue a minimal one-off HTTP(S) request to a LAN host over the tunnel.

        Dials the target, optionally wraps it in userspace TLS for ``https``,
        sends a single request, and reads the full ``Connection: close``
        response.

        Args:
            url: target URL; a bare ``host[:port]`` is treated as ``http://``.
            method: HTTP method.
            headers: extra request headers (override the defaults).
            body: optional request body; sets Content-Length when present.
            verify: whether to verify the server's TLS certificate.
            timeout: per-operation socket timeout in seconds.

        Returns:
            A ``(status, headers, body)`` tuple; headers are lower-cased.
        """
        import urllib.parse

        from .tls import TlsSocket

        u = urllib.parse.urlsplit(url if "://" in url else "http://" + url)
        host = u.hostname or ""
        port = u.port or (443 if u.scheme == "https" else 80)
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        sock = self.dial(host, port, timeout=timeout)
        sock.settimeout(timeout)
        if u.scheme == "https":
            sock = TlsSocket(sock, server_hostname=host, verify=verify)
        try:
            hdr = {"Host": host, "Connection": "close", "Accept": "*/*", "User-Agent": "telepy"}
            hdr.update(headers or {})
            if body:
                hdr["Content-Length"] = str(len(body))
            req = f"{method} {path} HTTP/1.1\r\n"
            req += "".join(f"{k}: {v}\r\n" for k, v in hdr.items()) + "\r\n"
            sock.sendall(req.encode() + (body or b""))
            raw = b""
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                raw += chunk
        finally:
            sock.close()
        head, _, payload = raw.partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1").split("\r\n")
        status = int(lines[0].split(" ", 2)[1]) if len(lines[0].split(" ")) > 1 else 0
        rheaders = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                rheaders[k.strip().lower()] = v.strip()
        return status, rheaders, payload

    def _ssh_client(self, host: str, username: str | None) -> paramiko.SSHClient:
        """Open a paramiko SSH client to ``host`` over a tunnel socket.

        Authenticates with the session's stored key file or password. Closes the
        underlying tunnel socket and raises ``SshError`` if the connect fails.
        """
        sock = self.dial(host, self._port)
        cli = paramiko.SSHClient()
        cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        use_key = bool(self._key)
        try:
            cli.connect(
                hostname=host,
                port=self._port,
                username=username or self._user,
                password=self._pw,
                key_filename=self._key,
                sock=sock,
                timeout=20,
                allow_agent=use_key,
                look_for_keys=use_key,
            )
        except Exception as e:
            try:
                sock.close()
            except Exception:
                pass
            raise SshError(f"SSH to {username or self._user}@{host} failed: {e}") from e
        return cli

    def exec(self, command: str, host: str | None = None, username: str | None = None) -> tuple[int, str, str]:
        """Run a single command over SSH and return ``(exit_status, stdout,
        stderr)``. Defaults to the console host and the session's SSH user."""
        cli = self._ssh_client(host or self.console.ip, username)
        try:
            return _ParamikoSession(cli).exec(command)
        finally:
            cli.close()

    # Convenience alias matching the original design sketch, e.g. t.ssh("uptime").
    ssh = exec

    def shell(self, host: str | None = None, username: str | None = None) -> int:
        """Open an interactive SSH shell; returns the remote exit status."""
        cli = self._ssh_client(host or self.console.ip, username)
        try:
            return _ParamikoSession(cli).shell()
        finally:
            cli.close()

    def close(self) -> None:
        """Tear down the net stack, tunnel, and signaling. Idempotent."""
        if self._closed:
            return
        self._closed = True
        try:
            self._net.stop()
        finally:
            try:
                self._tunnel.stop()
            finally:
                self._signaling.close()

    def __enter__(self) -> UserspaceSession:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()


class TunnelSession:
    """Mode A connection aggregate: the engine pumped to a real OS TUN device.

    Requires admin/root because it creates a TUN interface and installs routes.
    Once up, any application on the machine can reach the remote LAN. Split
    routes are installed by default; pass ``full=True`` to route all traffic
    (``0.0.0.0/0``) with an automatic endpoint-exclusion route so the encrypted
    WireGuard packets do not loop back into the tunnel.

    Ownership/threading: owns the started ``UserspaceTunnel`` and the TUN
    device, and runs a daemon pump thread that copies outbound IP packets from
    the device into the tunnel (inbound packets arrive via the tunnel's
    ``on_inner`` callback wired to ``dev.write_packet``).

    Lifecycle: construct via ``establish``; use as a context manager (or call
    ``close()``), which stops the pump, the tunnel, the device, and signaling
    exactly once.
    """

    def __init__(
        self,
        console: Console,
        client_ip: str,
        tunnel: UserspaceTunnel,
        dev,
        signaling,
        stop: threading.Event,
        full: bool,
        routes: list[str],
    ) -> None:
        self.console = console
        self.client_ip = client_ip
        self.full = full
        self.routes = routes
        self._tunnel = tunnel
        self._dev = dev
        self._signaling = signaling
        self._stop = stop
        self._closed = False

    @classmethod
    def establish(
        cls,
        *,
        signaling,
        ice_agent,
        key_factory,
        identity,
        console: Console,
        routes,
        full: bool = False,
        mtu: int = 1380,
        tun_name: str = "telepy",
        attempts: int = 4,
    ) -> TunnelSession:
        """Establish a Mode A session: bring up the engine, open and configure
        the platform TUN device (address, routes, MTU, optional DNS), and start
        the device-to-tunnel pump thread. On any failure the tunnel, device, and
        signaling are torn down before re-raising.

        Args:
            routes: split-tunnel destination prefixes (ignored when full).
            full: route all traffic and add an endpoint-exclusion route.
            mtu: TUN interface MTU.
            tun_name: desired interface name.
            attempts: max ICE attempts.
        """
        from .tun import open_tun

        tunnel, result = establish_engine(
            signaling=signaling,
            ice_agent=ice_agent,
            key_factory=key_factory,
            identity=identity,
            console=console,
            attempts=attempts,
        )
        dev = None
        try:
            dev = open_tun(tun_name)
            dev.open()
            dns = list(result.dns_addrs) or None
            dev.configure(
                result.client_ip, 24, list(routes), mtu=mtu, full=full, endpoint_ip=tunnel.endpoint[0], dns=dns
            )
            tunnel.on_inner = dev.write_packet
            stop = threading.Event()

            def pump() -> None:
                # Drain outbound IP packets from the OS TUN device and seal them
                # into the tunnel until shutdown is signalled.
                while not stop.is_set():
                    pkt = dev.read_packet(250)
                    if pkt:
                        tunnel.send_inner(pkt)

            threading.Thread(target=pump, name="telepy-tun", daemon=True).start()
        except Exception:
            tunnel.stop()
            if dev is not None:
                try:
                    dev.close()
                except Exception:
                    pass
            signaling.close()
            raise
        return cls(
            console=console,
            client_ip=result.client_ip,
            tunnel=tunnel,
            dev=dev,
            signaling=signaling,
            stop=stop,
            full=full,
            routes=list(routes),
        )

    def close(self) -> None:
        """Stop the pump, tunnel, TUN device, and signaling. Idempotent."""
        if self._closed:
            return
        self._closed = True
        self._stop.set()
        try:
            self._tunnel.stop()
        finally:
            try:
                self._dev.close()
            finally:
                self._signaling.close()

    def __enter__(self) -> TunnelSession:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()
