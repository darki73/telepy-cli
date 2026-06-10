# Overview: what UniFi Teleport is, and why it's clever

UniFi **Teleport** is Ubiquiti's one-tap remote-access feature. From the WiFiman
app you pick a console and, a second or two later, you are securely on a network
that may be thousands of kilometres away - behind its NAT, with no port
forwarding, no static IP, no VPN server to stand up, and nothing to configure on
either router. It just works.

It is worth pausing on how much has to go right for "it just works" to be true,
because Teleport makes a genuinely hard problem look trivial.

## The problem it solves

You want a secure, encrypted path between two machines that are *both* behind
NAT and neither of which has a public address. Normally that means one of:

- opening ports on a router (fragile, insecure, often impossible on carrier-grade
  NAT), or
- running and maintaining your own VPN server with a public endpoint (and hoping
  the network you're calling from allows it), or
- routing through a third-party overlay you have to set up and trust.

Teleport removes all of that. The console and the client each reach out to a
cloud rendezvous, discover a path to each other, and bring up a modern encrypted
tunnel directly between themselves - falling back to a relay only when a direct
path genuinely isn't possible. The user sees one button.

## The pieces (and where they're documented)

A Teleport connection is a small, well-composed sequence of independent systems,
each doing one job well:

| Stage | What happens | Why it's a good design |
|---|---|---|
| **[Identity](identity.md)** | SSO + MFA, then federation into short-lived, scoped cloud credentials | The client never holds long-lived secrets; every cloud call is individually signed |
| **[Directory](directory.md)** | The cloud lists your consoles and the subnets behind them | Zero static config - a client is fully portable and needs no per-site setup |
| **[Signaling](signaling.md)** | Two transports carry setup messages to a device with no public address | An HTTP-style request is delivered to a console through a cloud message bus |
| **[NAT traversal](nat-traversal.md)** | ICE/STUN candidate discovery + hole punching | A *direct* peer-to-peer path forms through two NATs; a relay is only a fallback |
| **[Data plane](wireguard.md)** | WireGuard over the punched path | Modern, fast, formally-analysed crypto; the punched port is reused so the NAT mapping stays valid |
| **[Keepalive](keepalive.md)** | A small authenticated heartbeat over the tunnel | Proves liveness cheaply and keeps the session registered without heavy control traffic |

The thing that deserves the most credit is **NAT traversal**. Punching a reliable,
direct path between two arbitrary home/office networks - and doing it fast enough
that a person perceives it as instant - is the part that defeats most homegrown
remote-access setups. Teleport made it a non-event.

## Where telepy fits

`telepy` is an independent client that performs this same, documented sequence
using **your own UI account** and **consoles you administer**. It is not a crack,
a bypass, or an exploit: it authenticates the way you already do, asks the cloud
the same questions the official app asks, and brings up the same kind of tunnel.

It exists for exactly one reason the official app doesn't cover yet - see
**[Why split tunneling](split-tunnel.md)** - and it tries hard to be a polite,
low-footprint participant in Ubiquiti's system; see
**[Good citizenship](good-citizen.md)**.

If you want to understand how secure, NAT-traversing remote access actually works
under the hood, the rest of these docs are a good tour - and a quiet appreciation
of a well-built feature.
