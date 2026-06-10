"""Userspace WireGuard data plane.

telepy runs WireGuard (and a small client-side TCP/IP stack) entirely in
userspace so it can own the single ICE-punched UDP socket. That lets it keep the
authenticated ``udp_echo`` keepalive -- which holds the Teleport session lease
open -- flowing on the *same* socket as the encrypted tunnel, which kernel
WireGuard can't do because it owns its socket exclusively. See
``docs/keepalive.md`` and ``docs/wireguard.md``.
"""
