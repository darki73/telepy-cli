# Why split tunneling - the one gap

This page is about the single thing that made `telepy` necessary.

## Full tunnel vs split tunnel

When the official app connects Teleport, it sends **all** of your machine's
traffic through the remote console (a *full tunnel*). For its primary use case -
"I'm out and about and need to manage my network as if I were home" - that is a
perfectly reasonable default.

But a full tunnel means that the instant you connect:

- your internet egresses from the remote site, so latency and geography change;
- you lose direct reachability to *other* networks you were using;
- long-lived sessions you already had (a call, a remote shell, a sync) can break;
- automation that needs the rest of the world while it touches one console can't.

A **split tunnel** routes only the subnets you actually want - the LANs behind the
console you're reaching - and leaves everything else on your normal connection. You
get to `ssh` into a console and keep talking to everything else at the same time.

```
Full tunnel                         Split tunnel (what telepy does)
-----------                         ------------------------------
all traffic ──► console ──► world   console LANs ──► console
                                    everything else ──► normal internet
```

## What telepy does about it

telepy speaks the same Teleport protocol but, by default, carries **only the
console's LAN subnets** over the tunnel - and even subtracts the subnets of the
site you're physically behind, so a `10.x` at home never collides with a `10.x` at
the far end. The rest of your machine is untouched.

It offers this two ways (see [architecture](telepy-architecture.md)):

- **no-admin, per-connection** access (`ssh`, `http`, a local SOCKS proxy), and
- a **system-wide split tunnel** via a TUN device when you want every app to reach
  the remote LAN.

For people who *do* want the original behaviour, telepy keeps a `--full` option
that routes everything - the same as the official app.

## A sincere request to Ubiquiti

I'd genuinely rather not maintain this.

> **Please add split tunneling to WiFiman.** 🙏

That's the whole ask. The protocol already carries the per-console subnets (the
[directory](directory.md) returns them); the client already knows exactly which
routes belong to the console. Letting a user choose "route only this console's
networks" instead of everything would cover this entire use case in the official,
supported, telemetry-included app - and I would happily archive this project and
go back to clicking your lovely button.

Until then, this is a polite, clean-room, bring-your-own-credentials way to have
remote access *and* the rest of your connection at the same time.
