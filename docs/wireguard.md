# The Encrypted Data Plane: WireGuard

Once teleport has a path - a single UDP 4-tuple hole-punched through both
NATs - every byte that crosses it is carried inside a **WireGuard** tunnel.
This is an excellent choice. WireGuard is small, fast, and built entirely from
modern, formally-analyzed cryptography; its handshake is a concrete instance of
the Noise framework and has been studied in the academic literature. Rather than
invent a bespoke transport, teleport stands its data plane on this well-understood
foundation, and `telepy` is an independent, interoperable client that speaks the
same protocol in userspace. This document explains how that data plane works
from the initiator's point of view.

## WireGuard in one paragraph

WireGuard authenticates and encrypts a session with the **`Noise_IKpsk2`**
handshake: a mutually-authenticated key agreement built on **Curve25519** ECDH,
with **ChaCha20-Poly1305** as the AEAD for both handshake fields and bulk
transport data, and **BLAKE2s** as the hash (and, keyed, as the KDF and the
`mac1`/`mac2` authenticators). The handshake derives a fresh pair of symmetric
transport keys; after that, application packets travel as compact authenticated
datagrams with almost no per-packet overhead. The full construction - message
formats, the rolling chaining-key/transcript-hash state machine, and the timer
discipline - is specified in the WireGuard whitepaper, *"WireGuard: Next
Generation Kernel Network Tunnel"* (see <https://www.wireguard.com/protocol/>).
The constant strings and message layouts are reproduced verbatim; a single
altered byte breaks wire compatibility.

## The handshake, from the initiator's seat

`telepy` always plays the **initiator** (the console is the responder). The
handshake is a tidy two-message exchange:

```
 telepy (initiator)                                console (responder)
        |                                                   |
        |  (1) Handshake Initiation  [type 1, 148 bytes]    |
        |   - sender index                                  |
        |   - ephemeral public  e_i                         |
        |   - AEAD( our static public S_i )                 |
        |   - AEAD( TAI64N timestamp )                      |
        |   - mac1 (keyed on responder static), mac2 = 0    |
        | ------------------------------------------------> |
        |                                                   |
        |  (2) Handshake Response    [type 2, 92 bytes]     |
        |   - sender index, echo of our index               |
        |   - ephemeral public  e_r                         |
        |   - AEAD( empty )   <- transcript proof           |
        | <------------------------------------------------ |
        |                                                   |
        |     === both sides split identical chaining key ===
        |        send_key / recv_key  (directional)         |
        |                                                   |
        |  (4) Transport Data        [type 4, repeated]     |
        | <===============================================> |
```

Conceptually the handshake threads two rolling values through every step:

- a **chaining key** `c` - the accumulating key material. Each Diffie-Hellman
  result, and finally the pre-shared key, is mixed into `c` through the BLAKE2s
  HKDF-style KDF. `c` is the entropy from which the transport keys are ultimately
  split.
- a **transcript hash** `h` - a running BLAKE2s digest over every public field
  on the wire. Because `h` is fed in as the AEAD associated data for each
  encrypted field, the *entire* conversation is authenticated: if either side
  saw a different sequence of bytes, the tags will not verify.

Walking the initiation: `c` and `h` are seeded from the protocol identity
constants and the responder's static public key, then the fresh ephemeral
`e_i` is mixed in. A first DH (`e_i · S_responder`) yields a key under which our
own static public key is encrypted - so a passive observer never learns the
initiator's identity. A second DH (`S_initiator · S_responder`) yields the key
that seals a **TAI64N timestamp**. That timestamp is the handshake's anti-replay
guard: the responder accepts an initiation only if its timestamp is strictly
greater than the last one it accepted from this static key, so a captured
initiation cannot be replayed later.

The response carries the responder's ephemeral `e_r` and a single AEAD-sealed
**empty payload**. `telepy` continues the same `c`/`h` chain - mixing `e_r`, the
`ee` DH (`e_i · e_r`), the `se` DH (`S_initiator · e_r`), and the PSK - and then
verifies that empty payload. Verification succeeding is the whole point: it
proves the responder arrived at a byte-identical transcript and the same chaining
key. With the default all-zero PSK the mix still runs exactly as the spec
mandates, leaving room to bind an out-of-band secret later. Finally `c` is split
into two directional keys; for the initiator the **first is the send key, the
second is the receive key**, and the responder mirrors that ordering.

## Transport data messages

After the split, payload travels in **type-4 transport-data** messages:

```
 type(1) | reserved(3) | receiver index(4) | counter(8) | AEAD( inner packet )
```

The inner IP packet is zero-padded up to a 16-byte boundary (which blurs exact
lengths) and sealed with ChaCha20-Poly1305. The 96-bit nonce is 32 zero bits
followed by a per-packet **little-endian 64-bit counter**, so no nonce is ever
reused under a key. The `receiver` index lets each side route an incoming frame
to the right session without any per-packet key trial. An **empty** transport
message (zero-length inner packet) is a passive keepalive - cheap, authenticated,
and enough to keep the path warm. On receive, a frame is accepted only if its
`receiver` matches our local index and its AEAD tag verifies; a forged or
replayed frame simply fails to open and is dropped.

## Rekey timers: keeping a long session healthy

WireGuard sessions are deliberately short-lived, and the protocol rekeys
**in-band, before** anything expires - so a multi-hour SSH session never
notices. `telepy` follows the spec's timer discipline, all measured against a
monotonic clock so wall-clock adjustments cannot disturb it:

- **`REKEY_AFTER_TIME` (110 s)** - once an established session reaches this age,
  the initiator proactively starts a fresh handshake, comfortably ahead of the
  hard expiry.
- **`REJECT_AFTER_TIME` (180 s)** - a session is considered dead past this age
  and must have been replaced already.
- **`REKEY_TIMEOUT` (5 s)** - if a handshake initiation gets no response, it is
  retransmitted on this interval until the response arrives.

During the brief overlap of a rekey, the previous receive key is retained
alongside the new one, so frames already in flight under the old key still
decrypt cleanly. The new session immediately becomes the sender; the changeover
is seamless.

## The port-reuse design

Here is the elegant part. The UDP socket that ICE hole-punched for connectivity
**is** the WireGuard endpoint. The same `(local addr, local port)` ↔
`(peer addr, peer port)` 4-tuple that the keepalives opened through both NATs is
exactly where WireGuard sends and receives. Nothing renegotiates a port; the NAT
mapping that was so carefully established stays valid for the life of the tunnel,
continuously refreshed by the very traffic flowing over it. Reusing the punched
port instead of allocating a second one means there is only ever **one** mapping
to keep alive, and the encrypted data plane inherits the reachability the path
setup already proved. It also lets `telepy` multiplex the authenticated
`udp_echo` keepalive that holds the teleport lease open onto the same socket as
the WireGuard transport - which is precisely why the data plane runs in
userspace rather than handing the socket to a kernel WireGuard device.

## Split routing

Crucially, the tunnel does not swallow all of the host's traffic. Only the
console's **LAN subnets** are routed across it - the addresses you actually need
to reach the management interface and the devices behind it. Everything else
continues over the normal default route. In WireGuard's own configuration
vocabulary this is the peer's `AllowedIPs`: a small set of destination prefixes,
not `0.0.0.0/0`. That selective routing is the foundation of split tunneling,
and it is what makes a teleport session feel like a precise, surgical reach into
one remote network rather than a full VPN takeover. See
[../docs/split-tunnel.md](../docs/split-tunnel.md) for how those routes are
chosen and installed.

### A generic config concept

For illustration only - all values below are fabricated examples
(RFC 1918 / documentation ranges, fake ports, fake base64 keys):

```ini
[Interface]
# the initiator (telepy) side
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=   # example only
Address    = 10.0.0.2/32

[Peer]
# the console (responder)
PublicKey  = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=   # example only
Endpoint   = 198.51.100.10:51820                            # the punched port
AllowedIPs = 192.168.1.0/24, 10.20.0.0/24                   # LAN subnets only
```

`telepy` builds the equivalent of this in code rather than on disk: a static
keypair, the peer's static public key, the punched endpoint, and the narrow set
of allowed destination prefixes.

## How telepy implements this

- **`src/telepy/adapters/wireguard/userspace/noise.py`** - the pure-Python
  `Noise_IKpsk2` cryptography for the initiator role. `Handshake.create_initiation`
  builds the type-1 message (ephemeral DH, encrypted static key, TAI64N
  timestamp, `mac1`); `Handshake.consume_response` continues the `c`/`h` chain
  through the `ee`/`se`/PSK mixes, verifies the empty-payload transcript proof,
  and splits the directional transport keys. `TransportSession.seal`/`open`
  frame and unframe type-4 messages with the WireGuard nonce layout, using
  Curve25519 ECDH and ChaCha20-Poly1305 from `cryptography` and BLAKE2s from the
  standard library.
- **`src/telepy/adapters/wireguard/userspace/tunnel.py`** - `UserspaceTunnel`,
  the running data plane. It owns the single ICE-punched UDP socket on one
  daemon thread, drives the initial handshake and the proactive rekey
  (`REKEY_AFTER_TIME` / `REKEY_TIMEOUT` / `REJECT_AFTER_TIME`), keeps both old
  and new receive sessions during a rekey overlap, emits WireGuard passive
  keepalives and the `udp_echo` lease keepalive on the same socket, and dispatches
  decrypted inner packets to the `on_inner` callback.
