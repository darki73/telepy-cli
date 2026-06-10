"""Pure-Python WireGuard cryptography - initiator role only.

Implements the WireGuard ``Noise_IKpsk2`` handshake and the ChaCha20Poly1305
transport-data layer as specified in the WireGuard protocol whitepaper
("WireGuard: Next Generation Kernel Network Tunnel", §5.4 "Messages" and
the Noise framework it builds on). We always act as the *initiator*: we emit
the handshake-initiation message (type 1), the peer (the console) replies with
a handshake-response (type 2), and from the shared chaining key we derive the
pair of transport keys used for type-4 data messages.

Why userspace crypto at all: kernel WireGuard owns its UDP socket exclusively,
which makes it impossible to multiplex an authenticated ``udp_echo`` keepalive
on the same 4-tuple. Driving the protocol here lets the engine share one socket
between WireGuard transport traffic and the keepalive.

Implementation notes / invariants:
  * No external binaries or wireguard-tools. Crypto primitives come from
    ``cryptography`` (X25519 ECDH, ChaCha20Poly1305 AEAD) and the standard
    library (BLAKE2s via ``hashlib``/``hmac``).
  * The handshake maintains two rolling values per the Noise spec: a chaining
    key ``c`` (mixed via the KDF on every DH / PSK input) and a transcript hash
    ``h`` (mixed via plain BLAKE2s over every wire field, used as AEAD
    associated data so the entire transcript is authenticated).
  * AEAD nonces are 32 bits of zero followed by a little-endian 64-bit counter;
    during the handshake the counter is always 0 (each key is single-use).
  * The initiator's first transport key is the *send* key and the second is the
    *recv* key; the responder mirrors this.
  * This module is responder-agnostic beyond consuming the response: there is no
    cookie/MAC2 challenge handling (we only ever send MAC2 = 0).

References: https://www.wireguard.com/protocol/ - the constant strings and
message layouts below are reproduced verbatim from the spec and MUST NOT change;
a single altered byte breaks wire compatibility.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"
LABEL_MAC1 = b"mac1----"
LABEL_COOKIE = b"cookie--"

MSG_INITIATION = 1
MSG_RESPONSE = 2
MSG_COOKIE = 3
MSG_TRANSPORT = 4

# message sizes (bytes)
SIZE_INITIATION = 148
SIZE_RESPONSE = 92

_ZERO_PSK = b"\x00" * 32


def _hash(data: bytes) -> bytes:
    """WireGuard ``HASH`` - 32-byte BLAKE2s digest (used for ``h`` and labels)."""
    return hashlib.blake2s(data, digest_size=32).digest()


def _mac(key: bytes, data: bytes) -> bytes:
    """WireGuard ``MAC`` - keyed 16-byte BLAKE2s (used for ``mac1``/``mac2``)."""
    return hashlib.blake2s(data, digest_size=16, key=key).digest()


def _hmac(key: bytes, data: bytes) -> bytes:
    """HMAC-BLAKE2s, the keyed primitive underpinning the WireGuard KDF."""
    return hmac.new(key, data, hashlib.blake2s).digest()


def _kdf(key: bytes, data: bytes, n: int) -> list[bytes]:
    """WireGuard ``KDF_n`` - HKDF-style expansion keyed with BLAKE2s-HMAC.

    Computes ``t0 = HMAC(key, data)`` (the HKDF "extract" step), then derives
    ``n`` output blocks via the HKDF "expand" chain
    ``t_i = HMAC(t0, t_{i-1} || byte(i))`` with ``t_0 = ""``. The WireGuard
    spec only ever uses ``n`` in {1, 2, 3}.

    Args:
        key: The current chaining key (or PSK-derived material) used as the
            extract salt.
        data: The input keying material to mix (a DH shared secret, the PSK,
            or an ephemeral public key).
        n: Number of 32-byte output blocks to return.

    Returns:
        A list of ``n`` independent 32-byte byte strings, in order.
    """
    t0 = _hmac(key, data)
    outs: list[bytes] = []
    prev = b""
    for i in range(1, n + 1):
        prev = _hmac(t0, prev + bytes([i]))
        outs.append(prev)
    return outs


def _dh(private: X25519PrivateKey, public_raw: bytes) -> bytes:
    """Curve25519 ECDH: ``X25519(private, public_raw)`` -> 32-byte shared secret."""
    return private.exchange(X25519PublicKey.from_public_bytes(public_raw))


def _aead_encrypt(key: bytes, counter: int, plaintext: bytes, aad: bytes) -> bytes:
    """ChaCha20Poly1305 AEAD seal with the WireGuard nonce layout.

    The 96-bit nonce is 32 zero bits followed by ``counter`` as a little-endian
    64-bit integer. During the handshake ``counter`` is always 0 (each derived
    key is used exactly once); for transport data it is the per-packet counter.
    Returns ``ciphertext || 16-byte Poly1305 tag``.
    """
    nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", counter)
    return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)


def _aead_decrypt(key: bytes, counter: int, ciphertext: bytes, aad: bytes) -> bytes:
    """ChaCha20Poly1305 AEAD open (inverse of :func:`_aead_encrypt`).

    Raises ``cryptography.exceptions.InvalidTag`` if the tag does not verify
    (wrong key, tampered ciphertext, or mismatched associated data).
    """
    nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", counter)
    return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)


def _tai64n(now: float | None = None) -> bytes:
    """12-byte TAI64N timestamp (WireGuard uses it for replay protection).

    Encoded as the TAI64 label (``0x4000000000000000 + 10 + secs``, big-endian
    64-bit) followed by a big-endian 32-bit nanosecond count. The responder
    rejects an initiation whose timestamp is not strictly greater than the last
    one it accepted from this static key, defeating handshake replay.

    Args:
        now: Unix epoch seconds (float). Defaults to the current wall clock.
    """
    if now is None:
        now = time.time()
    secs = int(now)
    nanos = int((now - secs) * 1e9)
    return struct.pack(">QI", 0x400000000000000A + secs, nanos)


def x25519_keypair() -> tuple[bytes, bytes]:
    """Generate a fresh Curve25519 keypair.

    Returns:
        ``(private_raw, public_raw)`` - both 32-byte raw encodings, suitable
        for a WireGuard static or ephemeral key.
    """
    priv = X25519PrivateKey.generate()
    from cryptography.hazmat.primitives import serialization

    pr = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pu = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return pr, pu


def public_from_private(private_raw: bytes) -> bytes:
    """Derive the 32-byte Curve25519 public key from a raw private key."""
    from cryptography.hazmat.primitives import serialization

    priv = X25519PrivateKey.from_private_bytes(private_raw)
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


@dataclass
class TransportSession:
    """Live ChaCha20Poly1305 transport keys for a completed handshake.

    Produced by :meth:`Handshake.consume_response`. Encapsulates the directional
    key pair and the routing indices needed to seal/open WireGuard type-4
    transport-data messages. The send counter is owned solely by :meth:`seal`
    and is monotonic; the peer enforces an anti-replay window on its side, and
    :meth:`open` simply trusts the AEAD tag to reject forged or replayed frames.

    Attributes:
        send_key: AEAD key for messages we transmit (initiator's first key).
        recv_key: AEAD key for messages we receive (initiator's second key).
        local_index: Our sender index; the peer stamps this into the
            ``receiver`` field of frames addressed to us.
        remote_index: The peer's sender index; we stamp it into the
            ``receiver`` field of frames we send to them.
        _send_counter: Per-session monotonic nonce counter for outbound frames.
        established_at: Wall-clock time the session was created (for rekey age).
    """

    send_key: bytes
    recv_key: bytes
    local_index: int  # our sender index (peer addresses us by this)
    remote_index: int  # peer's sender index (we address them by this)
    _send_counter: int = 0
    established_at: float = 0.0

    def seal(self, packet: bytes) -> bytes:
        """Wrap an inner packet as a WireGuard transport-data message (type 4).

        The plaintext is zero-padded up to a 16-byte boundary (a WireGuard
        requirement that hides exact lengths) and sealed under ``send_key`` with
        the current send counter as nonce. The wire frame is
        ``type(1) || reserved(3) || receiver(4) || counter(8) || enc(packet)``.

        Args:
            packet: The inner IP packet to tunnel, or ``b""`` for a
                keepalive (an empty transport message).

        Returns:
            The fully framed type-4 message ready to hand to the UDP socket.
        """
        ctr = self._send_counter
        self._send_counter += 1
        # pad plaintext to a multiple of 16 (WireGuard requirement)
        pad = (-len(packet)) % 16
        body = _aead_encrypt(self.send_key, ctr, packet + b"\x00" * pad, b"")
        return struct.pack("<BBBBI", MSG_TRANSPORT, 0, 0, 0, self.remote_index) + struct.pack("<Q", ctr) + body

    def open(self, msg: bytes) -> bytes | None:
        """Decrypt a transport-data message addressed to this session.

        Validates the message type and that the ``receiver`` index matches our
        ``local_index`` before attempting AEAD decryption under ``recv_key``
        with the frame's own counter as nonce.

        Args:
            msg: A raw datagram received on the WireGuard socket.

        Returns:
            The decrypted inner packet (still carrying its 16-byte-boundary zero
            padding, which the caller trims via the IP length field), ``b""``
            for a keepalive, or ``None`` if the message is not a transport frame
            for us or the AEAD tag fails to verify.
        """
        if len(msg) < 16 or msg[0] != MSG_TRANSPORT:
            return None
        receiver = struct.unpack_from("<I", msg, 4)[0]
        if receiver != self.local_index:
            return None
        counter = struct.unpack_from("<Q", msg, 8)[0]
        try:
            pt = _aead_decrypt(self.recv_key, counter, msg[16:], b"")
        except Exception:
            return None
        return pt  # caller trims trailing zero padding via IP length


class Handshake:
    """Drives the ``Noise_IKpsk2`` handshake from the initiator side.

    One instance models exactly one handshake attempt and is single-use: call
    :meth:`create_initiation` to produce the type-1 message, then feed the
    peer's type-2 reply to :meth:`consume_response` to obtain a
    :class:`TransportSession`. The instance carries the two rolling Noise values
    between those calls:

      * ``_chaining`` (``c``) - the chaining key, advanced by ``_kdf`` on every
        DH result and the PSK; it is the entropy from which the transport keys
        are finally derived.
      * ``_hash`` (``h``) - the running transcript hash, advanced by plain
        BLAKE2s over every public wire field and fed as AEAD associated data so
        the full transcript is authenticated.

    State: created -> ``create_initiation`` (``c``/``h`` seeded, ``e`` chosen)
    -> ``consume_response`` (``c``/``h`` finalised, keys split). Reusing an
    instance across attempts is not supported.

    Args:
        local_static_priv: Our 32-byte raw static private key.
        peer_static_pub: The peer's (console's) 32-byte raw static public key.
        preshared: Optional 32-byte PSK; an all-zero PSK (the default) is the
            "no PSK" case and still participates in the KDF per the spec.
    """

    def __init__(self, local_static_priv: bytes, peer_static_pub: bytes, preshared: bytes | None = None) -> None:
        self.s_priv = X25519PrivateKey.from_private_bytes(local_static_priv)
        self.s_pub = public_from_private(local_static_priv)
        self.peer_pub = peer_static_pub
        self.psk = preshared or _ZERO_PSK
        self.local_index = struct.unpack("<I", os.urandom(4))[0]
        self._e_priv: X25519PrivateKey | None = None
        self._chaining = b""
        self._hash = b""

    def create_initiation(self, now: float | None = None) -> bytes:
        """Build the WireGuard handshake-initiation (type-1) message.

        Seeds ``c``/``h`` from the protocol constants, picks a fresh ephemeral
        keypair, and performs the two initiator DH mixes - encrypting our static
        public key and a TAI64N timestamp into the message. ``c``/``h`` are
        saved on the instance for :meth:`consume_response`.

        Args:
            now: Optional epoch seconds for the timestamp (testing/replay).

        Returns:
            The 148-byte (:data:`SIZE_INITIATION`) wire message, including
            ``mac1`` and an all-zero ``mac2`` (we never solve a cookie).
        """
        # Seed the chaining key and transcript hash from the protocol identity.
        c = _hash(CONSTRUCTION)
        h = _hash(c + IDENTIFIER)
        h = _hash(h + self.peer_pub)  # bind the responder's static identity

        # Choose ephemeral e; mix its public into c and authenticate it in h.
        e_pr, e_pub = x25519_keypair()
        self._e_priv = X25519PrivateKey.from_private_bytes(e_pr)
        (c,) = _kdf(c, e_pub, 1)
        h = _hash(h + e_pub)

        # DH1 = DH(e_priv, peer_static): derive c' and key k, then encrypt our
        # static public under k with h as AAD (hides our identity from passive
        # observers; only the responder can decrypt it).
        c, k = _kdf(c, _dh(self._e_priv, self.peer_pub), 2)
        enc_static = _aead_encrypt(k, 0, self.s_pub, h)
        h = _hash(h + enc_static)

        # DH2 = DH(s_priv, peer_static): derive c'' and key k, then encrypt the
        # TAI64N timestamp under k with h as AAD (the responder's replay guard).
        c, k = _kdf(c, _dh(self.s_priv, self.peer_pub), 2)
        enc_ts = _aead_encrypt(k, 0, _tai64n(now), h)
        h = _hash(h + enc_ts)

        # Persist the rolling state for the response phase.
        self._chaining = c
        self._hash = h

        msg = struct.pack("<BBBBI", MSG_INITIATION, 0, 0, 0, self.local_index)
        msg += e_pub + enc_static + enc_ts
        # mac1 keys off the responder's static public so only a peer that knows
        # it (i.e. not a blind scanner) can produce a valid message.
        mac1 = _mac(_hash(LABEL_MAC1 + self.peer_pub), msg)
        msg += mac1 + b"\x00" * 16  # mac2 = 0 (no cookie yet)
        assert len(msg) == SIZE_INITIATION, len(msg)
        return msg

    def consume_response(self, msg: bytes) -> TransportSession:
        """Process the handshake-response (type-2) message and split keys.

        Continues the ``c``/``h`` chain from where :meth:`create_initiation`
        left off, performing the responder-supplied ephemeral mix plus the
        ``ee`` and ``se`` DH mixes and the PSK mix, then verifies the empty AEAD
        payload to confirm both sides arrived at the same transcript. On success
        the chaining key is split into the directional transport keys.

        Args:
            msg: The raw type-2 datagram from the peer (must be at least
                :data:`SIZE_RESPONSE` bytes).

        Returns:
            A live :class:`TransportSession` with send/recv keys and indices.

        Raises:
            ValueError: The message is not a response or its echoed receiver
                index does not match our ``local_index``.
            cryptography.exceptions.InvalidTag: The empty-payload AEAD check
                failed (mismatched keys/transcript - the handshake did not
                authenticate).
        """
        if len(msg) < SIZE_RESPONSE or msg[0] != MSG_RESPONSE:
            raise ValueError("not a handshake response")
        sender = struct.unpack_from("<I", msg, 4)[0]  # their index
        receiver = struct.unpack_from("<I", msg, 8)[0]  # echo of our index
        if receiver != self.local_index:
            raise ValueError("response receiver index mismatch")
        e_pub_r = msg[12:44]  # responder's ephemeral public
        enc_empty = msg[44:60]  # AEAD-sealed empty payload (transcript proof)

        assert self._e_priv is not None
        c = self._chaining
        h = self._hash

        # Mix the responder's ephemeral into c and authenticate it in h.
        (c,) = _kdf(c, e_pub_r, 1)
        h = _hash(h + e_pub_r)
        (c,) = _kdf(c, _dh(self._e_priv, e_pub_r), 1)  # ee: e_i  * e_r
        (c,) = _kdf(c, _dh(self.s_priv, e_pub_r), 1)  # se: s_i  * e_r
        # PSK mix: derives the next c, an h-mix value tau, and the key k that
        # protects the empty payload. With the default all-zero PSK this still
        # advances the chain exactly as the spec mandates.
        c, tau, k = _kdf(c, self.psk, 3)
        h = _hash(h + tau)
        # Authenticate the empty payload: success proves the responder derived
        # the identical transcript (raises InvalidTag otherwise).
        _aead_decrypt(k, 0, enc_empty, h)

        # Split the final chaining key into the two directional transport keys.
        # Initiator: first = send, second = recv (the responder mirrors this).
        send_key, recv_key = _kdf(c, b"", 2)
        return TransportSession(
            send_key=send_key,
            recv_key=recv_key,
            local_index=self.local_index,
            remote_index=sender,
            established_at=time.time(),
        )


def is_handshake_response(msg: bytes) -> bool:
    """True if ``msg`` begins with the type-2 (handshake-response) byte."""
    return len(msg) >= 1 and msg[0] == MSG_RESPONSE


def is_transport(msg: bytes) -> bool:
    """True if ``msg`` begins with the type-4 (transport-data) byte."""
    return len(msg) >= 1 and msg[0] == MSG_TRANSPORT
