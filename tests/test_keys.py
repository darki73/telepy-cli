"""Tests for CryptographyKeyFactory: X25519 WireGuard keypair generation."""

import base64

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from telepy.adapters.crypto.keys import CryptographyKeyFactory
from telepy.domain.models import WgKeypair


def _derive_pub_b64(private_b64):
    """Independently recompute the base64 public key from a base64 private key."""
    priv = X25519PrivateKey.from_private_bytes(base64.standard_b64decode(private_b64))
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.standard_b64encode(pub_raw).decode("ascii")


def test_generate_returns_wgkeypair():
    kp = CryptographyKeyFactory().generate()
    assert isinstance(kp, WgKeypair)
    assert isinstance(kp.private_key, str)
    assert isinstance(kp.public_key, str)


def test_generate_keys_decode_to_32_bytes():
    kp = CryptographyKeyFactory().generate()
    assert len(base64.standard_b64decode(kp.private_key)) == 32
    assert len(base64.standard_b64decode(kp.public_key)) == 32


def test_generate_public_matches_independent_derivation():
    kp = CryptographyKeyFactory().generate()
    assert kp.public_key == _derive_pub_b64(kp.private_key)


def test_from_private_reproduces_public_key():
    factory = CryptographyKeyFactory()
    kp = factory.generate()
    rebuilt = factory.from_private(kp.private_key)
    assert rebuilt.private_key == kp.private_key
    assert rebuilt.public_key == kp.public_key


def test_from_private_known_private_derives_expected_public():
    # A fixed 32-byte private scalar -> deterministic public key.
    priv_raw = bytes(range(32))
    priv_b64 = base64.standard_b64encode(priv_raw).decode("ascii")
    kp = CryptographyKeyFactory().from_private(priv_b64)
    assert kp.private_key == priv_b64
    assert kp.public_key == _derive_pub_b64(priv_b64)


def test_two_generate_calls_differ():
    factory = CryptographyKeyFactory()
    a = factory.generate()
    b = factory.generate()
    assert a.private_key != b.private_key
    assert a.public_key != b.public_key


def test_keys_are_standard_not_urlsafe_base64():
    # Standard base64 round-trips without error using the standard alphabet.
    kp = CryptographyKeyFactory().generate()
    assert base64.standard_b64encode(base64.standard_b64decode(kp.private_key)).decode() == kp.private_key
    assert base64.standard_b64encode(base64.standard_b64decode(kp.public_key)).decode() == kp.public_key
