# Good citizenship & legitimacy

`telepy` is built to be a respectful, low-impact participant in Ubiquiti's
ecosystem, not an adversary of it. This page states plainly what it is, what it
isn't, and how it behaves - both so you can make an informed choice and so the
project's intent is unambiguous.

## What telepy is

- An **independent, interoperable client** for UniFi Teleport.
- Used with **your own UI account** and **consoles you own or administer**.
- A **clean-room reimplementation**: it was written by describing how the
  *protocol* behaves, from the perspective of a participant in it - not by
  copying any Ubiquiti software.

## What telepy is not

- It does **not** contain or redistribute any Ubiquiti code, binaries, or assets.
- It does **not** decompile or disassemble the official app.
- It does **not** crack or circumvent any encryption, license, or copy
  protection. The cryptography it implements is the *open* WireGuard protocol; the
  keys are generated per session.
- It does **not** bypass authentication. It signs in with your own credentials and
  your own multi-factor approval, exactly as you already do.

## Cost: parity with the official client

A reasonable concern with any unofficial client is whether it imposes extra load
or cost on the vendor's infrastructure. telepy is designed for **parity** with a
normal Teleport session:

- It makes the **same** cloud calls the official client makes, the same way, with
  your own account - not more.
- After setup it adds **no** new control-plane traffic: WireGuard rekeys happen
  **in-band** (no cloud calls), and the keepalive is **data-plane only**.
- It **prefers a direct peer-to-peer path** and treats a relay as a fallback, so
  it doesn't lean on relay bandwidth any more than the official client.
- It does not poll, retry-storm, or hold more concurrent sessions than you use.

In other words, a telepy session costs the backend essentially what one official
session costs - the resources already provisioned for your account.

> If you embed telepy in automation, keep it polite: one session, backoff on
> failure, no reconnect loops. That keeps it indistinguishable from sanctioned use.

## Privacy

telepy does not send usage analytics or telemetry. That is a deliberate privacy
choice for the user; it takes nothing from anyone - there is simply no reporting.

## Trademarks & affiliation

telepy is **not affiliated with, authorized, or endorsed by Ubiquiti Inc.**
"UniFi", "WiFiman", and "Teleport" are trademarks of Ubiquiti Inc., used here only
to describe what this software interoperates with.

## Your responsibility

Using an unofficial client may be inconsistent with Ubiquiti's Terms of Service /
EULA. Whether to use telepy is between you and Ubiquiti. Use it only with consoles
you own or administer and with your own account.

This software is provided **as-is, with no warranty**. It can change network
routing on your machine; you use it entirely at your own risk.

## If Ubiquiti would prefer otherwise

I'd rather have the feature than the project. If you'd like changes - or would
simply rather this didn't exist - please reach out; see the note in
[Why split tunneling](split-tunnel.md). The best possible outcome here is split
tunneling landing in WiFiman and this repository becoming unnecessary.
