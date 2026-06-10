# How Teleport Enumerates Your Consoles

UniFi Teleport never asks you where your consoles are. You sign in once with your
Ubiquiti account, and the client simply *knows* every console you own: its name,
whether it is online and teleport-capable, the address to reach it on, and - the
detail that makes everything downstream possible - the LAN subnets that live
behind it. This is one of the quietly excellent pieces of the design: the console
inventory lives in the cloud, keyed to your identity, so a client needs zero
static configuration and ships with nothing site-specific baked in.

This document explains how that directory works and why it is the foundation for
correct split-tunnel routing.

## The cloud directory call

Teleport's source of truth for consoles is the UniFi SD-WAN **hosts** directory,
a cloud service that maps your account to the consoles registered under it:

```
GET cloudaccess.svc.ui.com/network-cloud/v2/sd-wan/hosts?withVpnConf=true
```

The request is authenticated with **AWS SigV4**, signed against the temporary
credentials your signed-in session already holds (service `execute-api`). Because
the call is scoped to *your* credentials, the response is scoped to *your*
consoles - there is no console id to guess, no per-site secret to provision, and
nothing in the client that has to be updated when you add or rename a console.
That is what makes a Teleport client distributable: it is the same binary for
everyone, and the account does all the personalization.

The `withVpnConf=true` parameter is the important one. It asks the directory to
include each site's network configuration, not just a bare "this console exists"
record. That network detail is exactly what a routing-aware client needs.

## What a console entry looks like

The directory returns a `data[]` array of host records. Each record describes one
console and, nested under it, the site(s) it serves and the networks within each
site. A single entry, with deliberately fake values, looks like this:

```json
{
  "hostId": "EXAMPLECONSOLEID:000000000",
  "hostName": "My Console",
  "connectionState": "CONNECTED",
  "sites": [
    {
      "wanIp": "203.0.113.10",
      "publicIp": "203.0.113.10",
      "networks": [
        {
          "networkName": "Default",
          "subnet": "10.20.0.0/24",
          "routerIp": "10.20.0.1",
          "routingAllowed": true
        },
        {
          "networkName": "IoT",
          "subnet": "10.20.30.0/24",
          "routerIp": "10.20.30.1",
          "routingAllowed": true
        },
        {
          "networkName": "Teleport",
          "subnet": "192.0.2.0/24",
          "routerIp": "192.0.2.1",
          "routingAllowed": true
        }
      ]
    }
  ]
}
```

Every field here earns its place:

- **`hostId`** - the stable cloud connection identity for the console. It doubles
  as the SD-WAN host id and as the connection id used later during signaling,
  taking the form `<hex>:<num>`. It does not change when you rename the console,
  which is what lets a client address a console reliably over time.
- **`hostName`** - the friendly, human-chosen name (`My Console`). This is what a
  user types; the client resolves it case-insensitively to the underlying
  `hostId`.
- **`connectionState`** - the live online / teleport-capable signal. A value of
  `CONNECTED` means the console is reachable right now and able to accept a
  teleport session; anything else means there is no point dialing it.
- **`sites[].networks[]`** - the routing payload. Each network carries its
  `networkName`, its `subnet` in CIDR form, the gateway `routerIp`, and a
  `routingAllowed` flag. Together these tell the client *what lives behind the
  console* and *how to reach it*.
- **`sites[].wanIp` / `sites[].publicIp`** - the site's public WAN address. This
  is not used to connect; it is used to recognize which site the client is
  *physically sitting behind* (more on that below).

### Selecting subnets and the management target

From one host record, the client derives two things.

The **routable LAN subnets** are the networks worth pulling through the tunnel.
A network qualifies only when it advertises a real `subnet` and `routerIp`, has
`routingAllowed` set, and is *not* the console's internal `Teleport` transfer
network - that transfer net (`192.0.2.0/24` in the example) is plumbing for the
tunnel itself, never a destination. So `My Console` above contributes
`10.20.0.0/24` and `10.20.30.0/24`, and nothing else.

The **management / SSH target** is the address you actually land on once the
tunnel is up. The client prefers the `Default` network's gateway, falls back to
the first routing-allowed gateway, and finally to the site `wanIp` - so there is
always a sensible address to reach even on unusual site layouts.

## Why this also drives correct routing

Knowing a console's subnets is necessary but not quite sufficient. Consider the
common case where you are *at home*, physically connected to the very console you
are teleporting through (or to one of your other sites). Pulling that site's own
LAN range through the tunnel would shadow the network you are already sitting on -
your local traffic would suddenly try to route through a tunnel back to itself.

The directory makes the fix possible because it reports each site's public WAN IP.
The client compares its own observed public IP against the `publicIp` of every
console; a match identifies the **home** site, and that site's subnets become
"home subnets" that must be kept *off* the tunnel. Every candidate route for the
target console is then checked for overlap (in either direction) against those
home subnets, and any overlapping range is dropped. What remains is the set of
routes that are genuinely remote and safe to send through the split tunnel - never
`0.0.0.0/0`, only the specific LAN ranges that belong behind the far console and
don't collide with where you already are.

This is the payoff of a directory that ships subnet data: the client can make a
correct, per-environment routing decision with no manual route lists and no risk
of hijacking the local network. See [nat-traversal.md](nat-traversal.md) and
[telepy-architecture.md](telepy-architecture.md) for how these selected routes
become the tunnel's AllowedIPs.

## How telepy implements this

- **`src/telepy/adapters/directory/cloud.py`** - `CloudDirectory` performs the
  SigV4-signed `GET /network-cloud/v2/sd-wan/hosts?withVpnConf=true` call,
  maps each `data[]` host record to a `Console` (extracting routable subnets,
  skipping the `Teleport` transfer net, and choosing the management IP), and
  exposes `list_consoles()` plus a `resolve(name_or_id)` lookup by id or
  case-insensitive name.
- **`src/telepy/domain/models.py`** - the immutable `Console` value object that
  carries `id` (the connection id / host id), `name`, `ip`, `teleport_supported`,
  the `subnets` tuple, and the site `public_ip`.
- **`src/telepy/application/routing.py`** - pure route planning: `find_home()`
  matches the client's public IP to a console's site, and `safe_routes()`
  subtracts any home subnet that overlaps a target subnet, yielding the
  split-tunnel route set.
