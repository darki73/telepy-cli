# telepy documentation

`telepy` is an independent, open-source client for **UniFi Teleport** - the
one-click secure remote-access feature built into UniFi consoles. These pages
explain, with genuine appreciation, **how Teleport works**, and how telepy speaks
the same protocol so you can reach consoles you administer on *your* terms -
including a split tunnel that the official app doesn't offer yet.

A note up front: this project exists because I *like* Teleport. The engineering
behind "tap one button and you're securely on a network behind two NATs on the
other side of the planet" is genuinely impressive, and most of these docs are an
attempt to explain *why* it's impressive. telepy doesn't fight that system - it
participates in it, with your own account and your own consoles.

## Start here

- **[Overview](overview.md)** - what Teleport is, the problem it elegantly solves,
  and a map of how a connection comes together.

## How Teleport works - a connection, end to end

Read in order for the full picture:

1. **[Identity & authentication](identity.md)** - single sign-on, multi-factor,
   and federation into short-lived, scoped cloud credentials.
2. **[Console directory](directory.md)** - the cloud catalogue of your consoles
   and the LAN subnets behind each one (so a client never needs static config).
3. **[Connection signaling](signaling.md)** - two complementary transports that
   deliver setup messages to a device with no public address.
4. **[Zero-config NAT traversal](nat-traversal.md)** - the clever part: a direct
   path through two NATs with no port forwarding.
5. **[The encrypted data plane](wireguard.md)** - WireGuard over the punched path.
6. **[Session keepalive](keepalive.md)** - the lightweight authenticated heartbeat
   that keeps a session live and registered.

## telepy itself

- **[Architecture](telepy-architecture.md)** - the hexagonal design and the two
  data-plane modes (no-admin userspace, and a system-wide TUN).
- **[Why split tunneling](split-tunnel.md)** - the one gap this project fills, and
  a sincere request to Ubiquiti.
- **[Good citizenship](good-citizen.md)** - own account, own consoles, clean-room
  interoperability, cost parity with the official client, and privacy.
