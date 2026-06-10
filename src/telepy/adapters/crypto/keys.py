"""KeyFactory adapter - WireGuard X25519 keypairs via `cryptography`.

Architectural role: an adapter on the `KeyFactory` port. The Teleport data plane
is a WireGuard tunnel, and WireGuard derives its handshake from Curve25519
(X25519) keys. This adapter generates a fresh ephemeral keypair per session (or
rehydrates one from a stored private key) and renders both halves in the
base64 wire format WireGuard expects.

Security: private key material lives only in memory as a `WgKeypair`; it is
never logged here. Keys are emitted as standard (not URL-safe) base64 of the
32-byte raw scalar/point, matching the WireGuard convention.
"""

from __future__ import annotations

import base64

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from ...domain.models import WgKeypair


def _b64(raw: bytes) -> str:
    """Encode raw key bytes as standard base64 (the WireGuard key format)."""
    return base64.standard_b64encode(raw).decode("ascii")


class CryptographyKeyFactory:
    """`KeyFactory` port backed by the `cryptography` library's X25519 primitives.

    Responsibilities: mint new WireGuard keypairs and reconstruct a keypair from
    a previously persisted private key. All raw key handling stays inside this
    adapter; callers receive only the base64-encoded `WgKeypair`.
    """

    def generate(self) -> WgKeypair:
        """Generate a fresh random X25519 keypair for a new tunnel session."""
        priv = X25519PrivateKey.generate()
        return self._from_obj(priv)

    def from_private(self, private_b64: str) -> WgKeypair:
        """Rebuild a keypair from a base64-encoded 32-byte X25519 private key.

        Args:
            private_b64: Standard-base64 raw private scalar.

        Returns:
            The `WgKeypair` with both private and derived public key.
        """
        priv = X25519PrivateKey.from_private_bytes(base64.standard_b64decode(private_b64))
        return self._from_obj(priv)

    @staticmethod
    def _from_obj(priv: X25519PrivateKey) -> WgKeypair:
        # Serialize the private scalar and derive the public point, both as the
        # 32-byte raw encoding, then base64 them into the WireGuard wire format.
        priv_raw = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return WgKeypair(private_key=_b64(priv_raw), public_key=_b64(pub_raw))
