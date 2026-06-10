# Keeping a Teleport session alive and registered

Once the tunnel is established, a Teleport session is not a fire-and-forget
connection. The console treats each connected client as a *lease* that must be
continuously proven live. The protocol does this with an elegant, lightweight
mechanism: a small authenticated heartbeat that rides inside the data plane and
periodically re-asserts the client's identity. As long as that heartbeat keeps
arriving, the console keeps the client registered as an active Teleport peer; if
it stops, the session goes idle and the lease is reclaimed.

This document describes that heartbeat - what the console provisions for it, the
exact request/response it carries, and why the design is so well suited to the
job. It is purely a data-plane concern and is independent of WireGuard's own
keepalive.

## What the console provisions

When the tunnel comes up, the console hands the client a small overlay to run the
heartbeat over:

- **An overlay address pair.** The tunnel is given a private IPv6 ULA pair inside
  `fd37::/120` - generically `fd37::2` for the client side and `fd37::1` for the
  console-side echo endpoint. This overlay lives entirely inside the encrypted
  tunnel; it is never visible on the carrier network.
- **A dedicated echo endpoint.** The console exposes a `udp_echo` service at a
  fixed address/port on that overlay (generically `fd37::1` on some assigned UDP
  port). This is the target the heartbeat is sent to and the source of every
  reply.
- **A per-session secret.** The session secret established during connect setup is
  what makes the heartbeat *authenticated* rather than a bare ping. Every
  heartbeat carries proof of possession of this secret.

Because the address pair and echo endpoint live on the tunnel overlay, the whole
heartbeat exchange is sealed inside WireGuard transport frames - the same socket,
the same encryption, no separate channel.

## The heartbeat exchange

Roughly every **1.5 seconds**, the client emits one small authenticated JSON
request to the echo endpoint. Each request carries an authentication token and a
monotonically incrementing request id; the echo service replies by echoing that
id back. The id lets the client correlate each reply with its request and confirm
the round trip.

Request (client → `fd37::1`, sealed inside the tunnel):

```json
{"session_secret_hash":"q1w2e3r4t5y6u7i8o9p0YWJjZGVmZ2hpamtsbW5vcA==","req_id":"42","timeout":3000}
```

Response (echo endpoint → `fd37::2`):

```json
{"req_id":"42"}
```

Field notes:

- `session_secret_hash` - the authentication token, the same on every request for
  the life of the session (see derivation below).
- `req_id` - a per-session counter that increments on every heartbeat; the reply
  carries the matching value.
- `timeout` - a server-side echo timeout hint in milliseconds.

The echo service silently drops any datagram that does not carry the correct
token, so only a genuine holder of the session secret can keep a session warm.

### Token derivation

The authentication token is a one-way function of the session secret:

```
session_secret_hash = base64(sha256(session_secret_string))
```

That is, the exact base64 session-secret *string* (as carried in the connect
exchange) is hashed with SHA-256 and the digest is base64-encoded. The token is
embedded verbatim in every heartbeat request.

## Why it is designed this way

This heartbeat is deliberately small and does three things at once, which is what
makes it such a clean piece of protocol design:

- **It authenticates liveness.** A plain ping proves only that *something* is on
  the wire. Because each heartbeat carries `session_secret_hash`, the console
  knows the packets come from the legitimate holder of *this* session's secret -
  liveness and identity are proven in a single exchange. An attacker who can see
  ciphertext but does not hold the secret cannot forge a heartbeat.
- **It is cheap.** The whole exchange is data-plane only: a sub-100-byte JSON
  datagram inside the existing tunnel, answered by a tiny echo. There are no cloud
  or control-plane calls on the keepalive path, so sustaining a session costs
  almost nothing and scales trivially across many concurrent clients.
- **It sustains the lease/registration.** The console treats the steady arrival of
  valid heartbeats as the signal that the client is still present. Each heartbeat
  refreshes the session's lease; without them the session crosses its idle TTL and
  is reclaimed. Keeping the heartbeat flowing is precisely what keeps the client
  *registered* as a live Teleport peer.

### Separate from the WireGuard keepalive

This is not the same thing as WireGuard's passive keepalive. WireGuard's keepalive
is an empty transport frame whose only purpose is to keep the NAT mapping and the
cryptographic session fresh between real traffic - it carries no application
meaning and the console does not interpret it as Teleport liveness. The two run
side by side on the same socket: WireGuard's keepalive holds the *transport* open,
while the authenticated `udp_echo` heartbeat holds the *Teleport lease* open. A
client that sent only WireGuard keepalives would keep a healthy tunnel and still
have its Teleport registration reclaimed.

Together, the authenticated heartbeat is what makes the client appear as a live,
registered Teleport client for as long as it chooses to stay connected.

## How telepy implements this

telepy is an independent, interoperable Teleport client; it speaks the same
data-plane protocol so it appears to the console as an ordinary live client.

- `src/telepy/adapters/wireguard/userspace/packets.py` - encodes the heartbeat
  itself: `session_secret_hash()` derives `base64(sha256(session_secret_string))`,
  `echo_payload()` builds the request JSON body with its `req_id`, `ipv6_udp()`
  wraps it as a raw IPv6/UDP datagram on the `fd37::/120` overlay, and
  `is_echo_pong()` recognizes the matching reply.
- `src/telepy/adapters/wireguard/userspace/tunnel.py` - runs the heartbeat. The
  `UserspaceTunnel` background thread emits one authenticated `udp_echo` packet per
  `EchoConfig.interval` (default 1.5 s) with an incrementing `echo_id`, seals it
  into the tunnel via `send_inner()`, and counts the returning pongs in
  `TunnelStats`. The WireGuard passive keepalive is driven on a separate timer in
  the same loop, keeping the two mechanisms cleanly independent.
