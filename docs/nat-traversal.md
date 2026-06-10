# Zero-Config NAT Traversal in UniFi Teleport

The most quietly impressive thing about UniFi Teleport is what it *doesn't* ask
you to do. You don't open a port. You don't forward UDP. You don't register a
public IP, configure a DDNS hostname, or poke a hole in a firewall. You click
once, and a few hundred milliseconds later a fully encrypted tunnel exists
between a laptop on a coffee-shop network and a console sitting in someone's
home - both of them behind NAT, neither of them publicly reachable.

That last sentence is the whole trick, and it's worth slowing down to
appreciate how genuinely hard the problem underneath it is.

## Why this is normally hard

The modern internet is mostly *not* a network of peers. It's a network of
clients hiding behind Network Address Translation. Your laptop has an address
like `10.0.5.23` that means nothing outside your local segment; the router in
front of it owns one scarce public address (say `203.0.113.7`) and rewrites the
source of every outbound packet on the fly, inventing a temporary port mapping
so it can route the reply back to you.

This works beautifully for *you reaching out* - you initiate, the NAT remembers
the mapping, replies come home. It fails completely for *someone reaching in*.
A console behind its own NAT at home has a private address like `192.168.1.40`
and a router at `198.51.100.12`. From the outside world there is simply no
address you can send a packet to that will arrive at that console. There's no
open port. The NAT only creates a mapping when traffic flows *outbound*, and it
discards anything inbound that doesn't match a mapping it already made.

So the situation Teleport solves looks like this:

```
   client side                                  console side
   -----------                                  ------------
   laptop                                        console
   10.0.5.23  --[ NAT ]-- 203.0.113.7    ?       198.51.100.12 --[ NAT ]-- 192.168.1.40
                              |                       |
                              +-----  internet  ------+
                          neither side has a public,
                          inbound-reachable address
```

Two NATs, no public endpoints, no port forwarding - and yet a direct
connection forms. The technique that makes it possible is **ICE** (Interactive
Connectivity Establishment), and the moment it depends on is called **hole
punching**.

## ICE: gather every possible address, then find one that works

ICE's core idea is humble and robust: instead of *guessing* how two peers can
reach each other, **collect every address each peer might be reachable at**, tell
the other side about all of them, and then **probe every combination** until one
pair of addresses actually carries a packet end to end. You don't have to be
clever about the network topology in advance; you just have to be willing to try
candidates and let the network tell you what works.

Each address a peer offers is called a **candidate**, and there are three kinds:

- **Host (local) candidates** - the addresses bound directly to the machine's
  own network interfaces, like `10.0.5.23:51820`. These work when both peers are
  on the same LAN, and are useless across the internet.
- **Server-reflexive candidates** - the *public* address and port a NAT assigns
  to an outbound flow, as seen from outside. The peer can't know this address by
  introspection; it has to *ask*. It sends a tiny request to a public **STUN**
  server, which replies, "the packet I received from you came from
  `203.0.113.7:62000`." That reflexive address is the candidate worth probing,
  because it's the public face of a NAT mapping that already exists.
- **Relayed candidates** - an address on a public **TURN** relay that will
  forward traffic for you. This always works, because the relay is publicly
  reachable by both sides, but every byte takes an extra hop through a third
  party. It's the safety net, not the goal.

Here is the candidate landscape and what hole punching does to it:

```
        CLIENT                                                 CONSOLE
   gathers candidates                                     gathers candidates
   ------------------                                     ------------------
   host    10.0.5.23:51820                                host    192.168.1.40:51820
   reflex  203.0.113.7:62000   <-- learned via STUN -->   reflex  198.51.100.12:48000
   relay   203.0.113.99:3478   (TURN, fallback)           relay   203.0.113.99:3478

                signaling channel exchanges candidate lists
   ------------------------------------------------------------------------
                       then both sides probe simultaneously
   ------------------------------------------------------------------------

   laptop  ──► 198.51.100.12:48000        (opens client NAT mapping outbound)
   console ──► 203.0.113.7:62000          (opens console NAT mapping outbound)

           the two outbound probes cross in flight; each one
           pre-creates the inbound mapping the other one needs
                                  │
                                  ▼
        ╔════════════════════════════════════════════════╗
        ║  direct peer-to-peer UDP path now established    ║
        ║  203.0.113.7:62000  <───────►  198.51.100.12:48000 ║
        ╚════════════════════════════════════════════════╝
                  (TURN relay sits idle as fallback)
```

### How STUN learns the reflexive address

A STUN Binding request is almost comically small: a 20-byte header carrying a
message type, a length, a fixed "magic cookie" that lets a receiver recognize
the protocol, and a random 96-bit transaction ID to match the reply to the
request. The client sends it to the STUN server; the server reads the source
address off the UDP packet *as it arrived* - i.e. after the NAT rewrote it - and
echoes that address back in an **XOR-MAPPED-ADDRESS** attribute.

The "XOR" matters for a subtle reason: the address and port are XORed against
the magic cookie before transmission. Some older NATs inspect packet payloads
and rewrite anything that looks like an IP address; obfuscating the address
keeps it from being silently mangled in transit. The receiver simply XORs it
back to recover `203.0.113.7:62000`. That value, the public face of an existing
NAT mapping, becomes the server-reflexive candidate.

## Connectivity checks: proving a path, and securing it

Gathering candidates produces a *list of guesses*. Turning a guess into a
nominated path requires a **connectivity check** - and this is where the
hole punching actually happens.

A connectivity check is itself a STUN Binding transaction, but two things make
it more than reflexive discovery:

1. **It's authenticated.** Each check carries a **MESSAGE-INTEGRITY** attribute:
   an HMAC-SHA1 computed over the message, keyed by a secret that is specific to
   this one session. Both peers learned that per-session secret out-of-band over
   the signaling channel, so a check that carries a valid integrity hash *proves*
   it came from the legitimate peer and not from a random host that happened to
   spray packets at the punched port. STUN (RFC 5389, refreshed by RFC 8489)
   specifies this attribute precisely so that interoperable implementations
   agree on exactly which bytes the HMAC covers - including a small but
   important detail: the message's declared length must already account for the
   trailing integrity attribute *before* the hash is computed.

2. **It's symmetric, with roles.** ICE designates one peer as **controlling**
   (master) and the other as **controlled** (slave). Both sides send checks and
   both sides answer the other's checks; the controlling side ultimately decides
   which validated pair to **nominate**. A path is only good once it's proven in
   *both directions* - you've received a success response to a request *you* sent,
   *and* you've answered a request the peer sent to you.

A single check, conceptually, walks like this:

```
1. Client picks a remote candidate, say 198.51.100.12:48000.
2. Client builds a Binding request:
      header(type=Binding-Request, txid=R) + MESSAGE-INTEGRITY(HMAC-SHA1, key=session_secret)
   and sends it to that candidate.
      -> the act of sending opens an OUTBOUND mapping on the client's NAT
3. Meanwhile the console is doing the exact same thing toward 203.0.113.7:62000.
      -> the console's outbound probe now matches the client NAT mapping from step 2,
         so it is no longer dropped - it arrives.
4. Client receives the console's request. It verifies the integrity hash with the
   shared secret, then replies with a Binding SUCCESS that echoes the console's
   address in an XOR-MAPPED-ADDRESS, also integrity-protected.
5. Client receives a SUCCESS response whose transaction ID matches a request it
   sent in step 2. That direction is now confirmed.
6. Both directions confirmed -> nominate this pair.
```

The beautiful part is step 2 and step 3 happening *at the same time*. Neither
NAT will accept an unsolicited inbound packet - but the instant each side sends
its own outbound probe, it creates the mapping that lets the *other* side's
probe through. The two probes cross in flight, and each one is the key that
unlocks the door for the other. Nothing was forwarded; nothing was configured.
The hole was punched by the simple act of both peers trying to reach each other
simultaneously. If, after a bounded window of retries, no direct pair ever
answers - some NATs are deliberately hostile to this, randomizing their port
mappings - ICE quietly falls back to the TURN relay, and the connection still
works, just with an extra hop.

## The detail that ties it all together: reuse the punched port

Here is the design choice that elevates Teleport from "clever" to "elegant." The
UDP socket that did all this probing - the one whose local port now sits behind
a freshly punched, peer-validated NAT mapping - **is the same socket the encrypted
tunnel uses next.**

Think about what that mapping represents at the moment nomination succeeds: it's
a live, bidirectional UDP path between two specific `ip:port` pairs that both
NATs have agreed to forward, validated end to end seconds ago. Throwing it away
to open a fresh socket for the tunnel would mean punching the hole all over
again. Instead, the nominated path explicitly records the *local port* that won,
and the side that nominates targets the peer's **active source address** - the
exact `ip:port` the peer's validated probes came from, which is also the source
its tunnel traffic will use. WireGuard then binds to that same local port and
sends to that same remote endpoint, and the encrypted handshake flows through a
mapping that's already open and already warm. The transition from "we proved a
path exists" to "we're carrying real traffic" is seamless. (See
[`wireguard.md`](wireguard.md) for what happens once the tunnel takes over.)

## How telepy implements this

telepy is an independent, interoperable Teleport client; this NAT-traversal
logic lives in a single self-contained adapter:

**`src/telepy/adapters/ice/native.py`** - `NativeIceAgent`, a native ICE agent
built over one UDP socket. Its two phases mirror the discussion above:

- **`gather(ice_servers)`** binds the UDP socket, enumerates host (interface)
  candidates from the local IPv4 addresses, and learns the server-reflexive
  candidate by sending a plain STUN Binding request to the first signaled
  `stun:` server and parsing the XOR-MAPPED-ADDRESS from the reply
  (`_stun_binding_request`, `_parse_xor_mapped`).

- **`traverse(result, ice_servers, session_secret)`** runs the authenticated
  connectivity checks. It builds MESSAGE-INTEGRITY-protected Binding requests
  keyed by the per-session secret (`_binding_request_mi` / `_with_integrity`),
  sprays them at the remote candidates each round to punch the NAT, answers the
  console's reciprocal checks with integrity-protected success responses
  (`_binding_response_mi`), and nominates only once *both* directions are
  confirmed - a success response to one of its own requests *and* an observed
  active source from the console. The returned `NominatedPath` carries the
  winning local port and the console's active source endpoint, so the WireGuard
  data plane can reuse the very mapping that probing just opened.

The whole agent sits behind an ICE port, so it can be swapped for an alternative
implementation (for example, an `aioice`-backed adapter) without touching the
rest of the system. The integrity-key secret is used only as an HMAC key and is
never logged.
