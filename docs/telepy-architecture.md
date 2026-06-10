# telepy Architecture: How an Independent Teleport Client Is Built

`telepy` is a standalone, interoperable client that speaks the UniFi Teleport
protocol. The UniFi protocol itself is an elegant piece of engineering: a console
advertises its reachability through a cloud directory, a short signaling exchange
mints an access grant and ICE configuration, NAT traversal warms a single UDP path,
and a WireGuard tunnel rides that exact path while an authenticated keepalive proves
liveness to the console. `telepy`'s job is to participate in that conversation
faithfully - and to do so on machines that may have no administrative rights at all.

This document describes how `telepy` is structured internally to hold up its end of
that protocol. It is about telepy's own design, not about the protocol's internals.

## Design at a glance

telepy follows a **hexagonal (ports-and-adapters)** architecture with three concentric
layers and a single composition root that wires them together:

- A pure **`domain`** layer - value objects and errors with no I/O.
- An **`application`** layer - driven-side **ports** (`typing.Protocol`) plus
  use-cases that orchestrate them.
- A set of **`adapters`** that implement the ports against real I/O (cloud APIs, MQTT,
  ICE, WireGuard, SSH, OS network devices).
- A **composition root** (`src/telepy/composition.py`) that performs dependency
  injection: it builds each port lazily with a sensible platform default, and lets any
  port be overridden by keyword argument.

The payoff is concrete: the core logic depends only on small protocol interfaces, so
every adapter is swappable (a fake signaling transport in a test, an alternate WireGuard
backend on a new platform), the heavy and optional third-party dependencies stay
isolated at the edges, and the orchestration is testable without touching a network.

```mermaid
flowchart TB
    facade["facade.Telepy / cli\n(driving side)"]
    subgraph app["application layer"]
        uc["use-cases\n(EstablishSession, ListConsoles)"]
        ports["ports (typing.Protocol)\nConsoleDirectory · TeleportSignaling · IceAgent\nKeyFactory · WireGuardController · SshClient · CredentialsProvider"]
    end
    dom["domain\nvalue objects + errors\n(Console, AccessGrant, ConnectResult, ...)"]
    subgraph adapters["adapters (implement the ports)"]
        dir["directory.cloud"]
        sig["signaling.{mqtt,cloud,composite}"]
        ice["ice.native"]
        wg["wireguard.{windows,linux}"]
        us["wireguard.userspace\n(engine · tcpip · tls · proxy · tun)"]
        ssh["ssh.paramiko_client"]
        cred["credentials.{sso,service_json}"]
    end
    root["composition.build_container\n(DI + per-port overrides)"]

    facade --> uc --> ports
    uc --> dom
    ports -. implemented by .-> adapters
    root -- injects --> facade
    root -- builds --> adapters
```

### The composition root

`build_container` (`src/telepy/composition.py`) is the only place that knows about
concrete adapters and the host platform. Each port argument defaults to `None` and is
filled in lazily; passing a real object instead skips that default entirely - the
override hook used by tests and alternate transports. Adapter imports are deferred into
the functions that need them, so importing the top-level package pulls in no optional
dependency. The assembled `Container` exposes the facade-facing entry points
(`open_userspace`, `open_tunnel`, `establish_session`, `list_consoles`) and carries the
client `ClientIdentity` that the console sees in its UI.

### The ports

The driven-side contracts live in `src/telepy/application/ports.py`, all expressed as
`typing.Protocol` so any structurally-compatible object plugs in without inheritance:

| Port | Responsibility |
| --- | --- |
| `ConsoleDirectory` | Enumerate and resolve the consoles on the account. |
| `CredentialsProvider` | Supply the AWS credentials that authenticate signaling. |
| `TeleportSignaling` | The transport-agnostic negotiation RPCs: `access_request`, `ice_configuration`, `connect`. |
| `IceAgent` | Gather candidates, run connectivity checks, and keep the punched socket's NAT mapping warm for WireGuard to reuse. |
| `KeyFactory` | Mint WireGuard keypairs. |
| `WireGuardController` | Bring a system tunnel up/down and reap stale interfaces (Mode A, kernel-WG path). |
| `SshClient` | Open SSH sessions to a target reachable through the tunnel. |

Because `TeleportSignaling` is one interface, callers never see whether a given call
rides the MQTT tunnel or the cloud HTTPS API - `CompositeSignaling` makes that choice
behind the port.

## Two data-plane modes

telepy exposes the same negotiated tunnel two ways. The shared bring-up path,
`establish_engine` (`src/telepy/adapters/wireguard/userspace/session.py`), runs
signaling + ICE (retrying the NAT punch up to four times), keeps the resulting punched
UDP socket, starts a `UserspaceTunnel` on it, and waits for the first WireGuard
handshake to complete. From there the two modes diverge only in where the inner IP
packets go.

| | **Mode B - `UserspaceSession`** | **Mode A - `TunnelSession`** |
| --- | --- | --- |
| Admin / root | **None** | Required (TUN device + routes) |
| Scope | In-process transports only | System-wide for every app on the host |
| Mechanism | Userspace WireGuard engine + userspace TCP/IP stack | Userspace WireGuard engine + real OS TUN device |
| Surfaces | `dial` / `ssh` / `http` / SOCKS5 proxy | Transparent split tunnel (optional full tunnel) |
| Best for | Automation, headless boxes, CI, containers | Interactive use, arbitrary native clients |
| Entry point | `Container.open_userspace` | `Container.open_tunnel` |

### Why Mode B runs the network stack in userspace

The Teleport data path is a single UDP socket: the same NAT mapping that ICE warmed
must carry both the WireGuard transport packets and the authenticated keepalive that
keeps the console satisfied. A kernel WireGuard interface would take ownership of that
socket and leave no room for telepy to share it. So Mode B runs **everything in
userspace** - the WireGuard engine and a small client-side TCP/IP stack both sit above
that one Python socket, and the keepalive travels right alongside the tunnelled data.
The decisive benefit is that **Mode B needs no elevation**: it is ideal for automation,
headless machines, and anywhere a TUN device is unavailable or undesirable.

`UserspaceSession` owns the started `UserspaceTunnel` and a `UserspaceNet` TCP/IP stack,
and exposes high-level transports, none of which touch the OS routing table:

- `dial(host, port)` - a raw TCP connection returning a socket-like `TunnelSocket`.
- `request(url, ...)` - a minimal one-off HTTP(S) call, wrapping the dialed socket in
  userspace TLS for `https`.
- `serve_socks(...)` - a local SOCKS5 proxy forwarding through the tunnel.
- `exec` / `ssh` / `shell` - paramiko SSH driven over a `TunnelSocket`.

Because nothing touches the OS routing table here, there is no local/remote subnet
overlap to manage - targets (IP literals) are simply dialed through the tunnel.

### Why Mode A needs a real device

For a system-wide split tunnel - so any application on the machine can reach the remote
LAN - telepy installs a real OS TUN device and routes. That inherently needs
administrative privilege. `TunnelSession.establish` pumps the same engine to that device:
a daemon thread drains outbound IP packets from the device and seals them into the
tunnel, while inbound decrypted packets arrive via the tunnel's `on_inner` callback wired
to `dev.write_packet`. Pass `full=True` for a full tunnel (`0.0.0.0/0`) with an automatic
endpoint-exclusion route, so the encrypted WireGuard packets never loop back into the
tunnel.

## The userspace stack, piece by piece

All of these live under `src/telepy/adapters/wireguard/userspace/`.

### The engine - one socket, three jobs

`UserspaceTunnel` (driven via `establish_engine` in `session.py`) owns the punched UDP
socket and runs the WireGuard role end to end: the Noise **handshake**, the periodic
authenticated **keepalive**, and **rekey** - all on that single shared socket. It exposes
`send_inner` for outbound inner IP packets and an `on_inner` callback for inbound ones,
which is exactly the seam the higher layers attach to (the TCP/IP stack in Mode B, the
TUN device in Mode A). Keeping all three jobs on one socket is what lets the keepalive
share the tunnel's NAT mapping.

### The TCP/IP stack - `tcpip.py`

A compact, **client-only** implementation of TCP over IPv4 (RFC 793 / RFC 9293) that runs
entirely in userspace, because this path has no kernel IP stack. It is deliberately scoped
to just enough TCP to open client connections and move a reliable, ordered byte stream:

- **Active open only** (`SYN -> SYN/ACK -> ACK`); no listen/accept.
- Cumulative acknowledgements with a single-MSS-at-a-time **retransmit**.
- A send window bounded by the peer's advertised receive window.
- **RTO-driven retransmission** with exponential backoff (no RTT estimation, no fast
  retransmit, no SACK).
- Simple out-of-order **reassembly** via a per-connection buffer.
- Graceful (FIN) and abortive (RST) teardown.

All sequence-number comparisons use 32-bit serial arithmetic (RFC 1982 style), so
wraparound past `2**32` is handled correctly. The inner MSS is kept small so each segment
fits inside a WireGuard transport message inside the outer UDP datagram. `UserspaceNet`
holds the connection table keyed by `(local_port, remote_ip, remote_port)`, routes
decrypted inbound packets to the right `_Conn` (answering unknown flows with a RST), and
runs a 50 ms timer thread that drives retransmission and reaps closed connections.
`UserspaceNet.dial` returns a `TunnelSocket` - the socket-like surface
(`send`/`recv`/`sendall`/`close`/`settimeout`) that paramiko and the HTTP client expect.

### TLS over a memory BIO - `tls.py`

`ssl.wrap_socket` requires a real file descriptor, which a `TunnelSocket` does not have.
`TlsSocket` instead drives the TLS state machine itself over a pair of `ssl.MemoryBIO`
objects: `_in` holds inbound ciphertext awaiting the engine, `_out` holds outbound
ciphertext awaiting the peer, and a `_flush` / `_feed` pump shuttles bytes between the
BIOs and the inner socket whenever an operation reports `SSLWantReadError`. This is what
makes `telepy http` work against a console's HTTPS endpoints with no real fd. Certificate
verification defaults off because the console presents a self-signed certificate.

### The SOCKS5 front end - `proxy.py`

`Socks5Server` is a thin Mode B front end that publishes the userspace tunnel as a
standard local SOCKS5 endpoint, so unmodified clients (browsers, `curl`, ...) reach the
remote LAN with no OS routing changes. It is a minimal no-auth, CONNECT-only server: each
client gets a daemon thread, each direction of an established connection gets a `_pipe`
thread, and `dial` (typically `UserspaceSession.dial`) is the only tunnel coupling.
Because it forwards raw TCP, any TLS stays end-to-end between the client and the target
server - the proxy itself does no TLS. IPv4/IPv6 literals are dialed directly; domain
names work only when they are themselves IP literals (there is no DNS over the tunnel).

### The OS TUN devices - `tun.py`

For Mode A, `open_tun(name)` returns the platform-appropriate device behind one common
interface (`open` / `configure` / `read_packet` / `write_packet` / `close`):

- **Windows** - wintun (`WintunDevice`).
- **Linux** - `/dev/net/tun` with a `TUNSETIFF` ioctl in `IFF_TUN | IFF_NO_PI` mode (raw
  IP frames, no 4-byte prefix), configured with `ip`. Needs root or `CAP_NET_ADMIN`.
- **macOS** - a `utun` control socket opened via `PF_SYSTEM` / `SYSPROTO_CONTROL`, whose
  frames carry a 4-byte address-family header this module strips/prepends. Needs root.

In `full=True` mode each backend pins an endpoint-exclusion host route to the real default
gateway before claiming the default route, so the encrypted WireGuard packets bypass the
tunnel instead of looping into it.

## Split-route selection

A split tunnel must never let the remote LAN's addresses collide with the LAN you are
physically sitting on. telepy plans routes by **subtracting the subnets of the site you
are behind** from the target console's subnets. `Telepy.plan_routing`
(`src/telepy/facade.py`) resolves the target, learns your public IP
(`adapters/netinfo.fetch_public_ip`), matches it against the other consoles on the account
to identify the **home** site (`application/routing.find_home`), and computes
`safe_routes(target.subnets, home.subnets)` - returning the safe prefixes plus the
excluded ones. Mode A installs the safe set so local and remote addresses can never
overlap; Mode B sidesteps the question entirely, since it never alters OS routing.

## Source-module pointers

- Composition / DI: `src/telepy/composition.py`
- Ports: `src/telepy/application/ports.py`
- Session aggregates (Mode A & B, shared engine bring-up): `src/telepy/adapters/wireguard/userspace/session.py`
- Userspace TCP/IP: `src/telepy/adapters/wireguard/userspace/tcpip.py`
- Userspace TLS: `src/telepy/adapters/wireguard/userspace/tls.py`
- SOCKS5 proxy: `src/telepy/adapters/wireguard/userspace/proxy.py`
- OS TUN devices: `src/telepy/adapters/wireguard/userspace/tun.py`
- Route planning: `src/telepy/facade.py` (`plan_routing`) + `src/telepy/application/routing.py`
