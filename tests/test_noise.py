"""Tests for telepy's pure-Python WireGuard Noise_IKpsk2 crypto.

The module under test only implements the *initiator* side of the handshake.
To exercise a full handshake round-trip we implement a minimal *responder*
here in the test file, mirroring the initiator math (same KDF/hash mixing
order from the WireGuard spec / the module's own create_initiation +
consume_response). The responder parses the type-1 initiation, derives the
identical c/h chain, and emits a type-2 response so that the initiator's
``consume_response`` can complete and we can assert the directional keys match.
"""

from __future__ import annotations

import struct

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from telepy.adapters.wireguard.userspace import noise


def _responder_handshake(msg: bytes, resp_static_priv: bytes, psk: bytes | None = None):
    """Minimal WireGuard responder mirroring noise.Handshake's math.

    Consumes a type-1 initiation ``msg`` (built by the initiator using the
    responder's static *public* key) and returns
    ``(response_bytes, send_key, recv_key, responder_index)`` where the keys are
    from the *responder's* perspective: ``send_key`` is what the responder uses
    to transmit (== initiator recv_key) and ``recv_key`` is what it receives on
    (== initiator send_key).
    """
    psk = psk or (b"\x00" * 32)
    s_priv = X25519PrivateKey.from_private_bytes(resp_static_priv)
    s_pub = noise.public_from_private(resp_static_priv)

    # parse initiation
    assert msg[0] == noise.MSG_INITIATION
    initiator_index = struct.unpack_from("<I", msg, 4)[0]
    e_pub_i = msg[8:40]
    enc_static = msg[40:88]  # 32 + 16 tag
    enc_ts = msg[88:116]  # 12 + 16 tag

    # seed c/h exactly as create_initiation does, but with our own static pub.
    c = noise._hash(noise.CONSTRUCTION)
    h = noise._hash(c + noise.IDENTIFIER)
    h = noise._hash(h + s_pub)

    (c,) = noise._kdf(c, e_pub_i, 1)
    h = noise._hash(h + e_pub_i)

    # DH1 = DH(s_priv, e_pub_i) -> decrypt initiator static
    c, k = noise._kdf(c, noise._dh(s_priv, e_pub_i), 2)
    init_static = noise._aead_decrypt(k, 0, enc_static, h)
    h = noise._hash(h + enc_static)

    # DH2 = DH(s_priv, init_static) -> decrypt timestamp
    c, k = noise._kdf(c, noise._dh(s_priv, init_static), 2)
    noise._aead_decrypt(k, 0, enc_ts, h)  # raises InvalidTag if transcript wrong
    h = noise._hash(h + enc_ts)

    responder_index = 0x11223344
    e_pr_r, e_pub_r = noise.x25519_keypair()
    e_priv_r = X25519PrivateKey.from_private_bytes(e_pr_r)

    (c,) = noise._kdf(c, e_pub_r, 1)
    h = noise._hash(h + e_pub_r)
    # ee: e_r * e_i   (responder ephemeral with initiator ephemeral)
    (c,) = noise._kdf(c, e_priv_r.exchange(X25519PublicKey.from_public_bytes(e_pub_i)), 1)
    # se (from responder side): e_r * s_i  (responder ephemeral with initiator static)
    (c,) = noise._kdf(c, e_priv_r.exchange(X25519PublicKey.from_public_bytes(init_static)), 1)
    c, tau, k = noise._kdf(c, psk, 3)
    h = noise._hash(h + tau)
    enc_empty = noise._aead_encrypt(k, 0, b"", h)

    response = struct.pack("<BBBBI", noise.MSG_RESPONSE, 0, 0, 0, responder_index)
    response += struct.pack("<I", initiator_index)
    response += e_pub_r + enc_empty
    # pad mac1 + mac2 to reach SIZE_RESPONSE
    response += b"\x00" * (noise.SIZE_RESPONSE - len(response))

    # responder splits: first key = recv (mirror of initiator's send), second = send
    r_recv_key, r_send_key = noise._kdf(c, b"", 2)
    return response, r_send_key, r_recv_key, responder_index


def test_full_handshake_roundtrip_keys_match():
    i_priv, _i_pub = noise.x25519_keypair()
    r_priv, r_pub = noise.x25519_keypair()

    hs = noise.Handshake(i_priv, r_pub)
    init_msg = hs.create_initiation()

    response, r_send_key, r_recv_key, r_index = _responder_handshake(init_msg, r_priv)
    session = hs.consume_response(response)

    assert isinstance(session, noise.TransportSession)
    # initiator send == responder recv, initiator recv == responder send
    assert session.send_key == r_recv_key
    assert session.recv_key == r_send_key
    assert session.remote_index == r_index
    assert session.local_index == hs.local_index


def test_full_handshake_roundtrip_with_psk():
    psk = bytes(range(32))
    i_priv, _ = noise.x25519_keypair()
    r_priv, r_pub = noise.x25519_keypair()

    hs = noise.Handshake(i_priv, r_pub, preshared=psk)
    init_msg = hs.create_initiation()
    response, r_send_key, r_recv_key, _ = _responder_handshake(init_msg, r_priv, psk=psk)
    session = hs.consume_response(response)

    assert session.send_key == r_recv_key
    assert session.recv_key == r_send_key


def test_handshake_transport_endtoend():
    """After a real handshake, data sealed by one side opens on the other."""
    i_priv, _ = noise.x25519_keypair()
    r_priv, r_pub = noise.x25519_keypair()
    hs = noise.Handshake(i_priv, r_pub)
    init_msg = hs.create_initiation()
    response, r_send_key, r_recv_key, r_index = _responder_handshake(init_msg, r_priv)
    init_session = hs.consume_response(response)

    # Build the responder's session object from its own keys/indices.
    resp_session = noise.TransportSession(
        send_key=r_send_key,
        recv_key=r_recv_key,
        local_index=r_index,
        remote_index=hs.local_index,
    )

    payload = b"hello over the tunnel"
    framed = init_session.seal(payload)
    opened = resp_session.open(framed)
    assert opened is not None
    assert opened.startswith(payload)

    # and the other direction
    reply = b"pong"
    framed2 = resp_session.seal(reply)
    opened2 = init_session.open(framed2)
    assert opened2 is not None
    assert opened2.startswith(reply)


def test_initiation_size():
    i_priv, _ = noise.x25519_keypair()
    _, r_pub = noise.x25519_keypair()
    hs = noise.Handshake(i_priv, r_pub)
    msg = hs.create_initiation()
    assert len(msg) == noise.SIZE_INITIATION == 148
    assert msg[0] == noise.MSG_INITIATION


def test_response_size():
    i_priv, _ = noise.x25519_keypair()
    r_priv, r_pub = noise.x25519_keypair()
    hs = noise.Handshake(i_priv, r_pub)
    init_msg = hs.create_initiation()
    response, _, _, _ = _responder_handshake(init_msg, r_priv)
    assert len(response) == noise.SIZE_RESPONSE == 92
    assert response[0] == noise.MSG_RESPONSE


def _fresh_session_pair():
    """Two paired sessions with shared keys (no handshake needed)."""
    key_a = b"\x01" * 32  # initiator send / responder recv
    key_b = b"\x02" * 32  # initiator recv / responder send
    a = noise.TransportSession(send_key=key_a, recv_key=key_b, local_index=1, remote_index=2)
    b = noise.TransportSession(send_key=key_b, recv_key=key_a, local_index=2, remote_index=1)
    return a, b


def test_transport_roundtrip_both_directions():
    a, b = _fresh_session_pair()
    payload = b"the quick brown fox jumps over the lazy dog"
    assert b.open(a.seal(payload)).startswith(payload)
    assert a.open(b.seal(payload)).startswith(payload)


def test_transport_roundtrip_various_lengths():
    a, b = _fresh_session_pair()
    for n in (1, 15, 16, 17, 31, 32, 100, 1500):
        payload = bytes(i % 251 for i in range(n))
        opened = b.open(a.seal(payload))
        assert opened is not None
        assert opened[:n] == payload


def test_transport_empty_keepalive_roundtrips_to_empty():
    a, b = _fresh_session_pair()
    framed = a.seal(b"")
    opened = b.open(framed)
    assert opened == b""


def test_seal_padding_is_multiple_of_16():
    a, _ = _fresh_session_pair()
    # 5-byte payload -> padded to 16 plaintext bytes; framed = 16 header
    # + 16 ciphertext + 16 tag = 48.
    framed = a.seal(b"abcde")
    assert len(framed) == 16 + 16 + 16


def test_seal_frame_header_fields():
    a, _ = _fresh_session_pair()
    framed = a.seal(b"x")
    msg_type, r0, r1, r2, receiver = struct.unpack_from("<BBBBI", framed, 0)
    assert msg_type == noise.MSG_TRANSPORT
    assert (r0, r1, r2) == (0, 0, 0)
    assert receiver == a.remote_index


def test_open_rejects_wrong_type_byte():
    a, b = _fresh_session_pair()
    framed = bytearray(a.seal(b"data"))
    framed[0] = noise.MSG_INITIATION  # not a transport frame
    assert b.open(bytes(framed)) is None


def test_open_rejects_wrong_receiver_index():
    a, b = _fresh_session_pair()
    framed = bytearray(a.seal(b"data"))
    # corrupt the receiver index (bytes 4..8) to something != b.local_index
    struct.pack_into("<I", framed, 4, 0xDEADBEEF)
    assert b.open(bytes(framed)) is None


def test_open_rejects_corrupted_ciphertext():
    a, b = _fresh_session_pair()
    framed = bytearray(a.seal(b"important payload"))
    framed[-1] ^= 0xFF  # flip a tag byte
    assert b.open(bytes(framed)) is None


def test_open_rejects_corrupted_body():
    a, b = _fresh_session_pair()
    framed = bytearray(a.seal(b"important payload"))
    framed[20] ^= 0x01  # flip a ciphertext byte
    assert b.open(bytes(framed)) is None


def test_open_rejects_too_short_message():
    _, b = _fresh_session_pair()
    assert b.open(b"\x04\x00\x00") is None


def test_open_rejects_wrong_key():
    a, _ = _fresh_session_pair()
    framed = a.seal(b"data")
    wrong = noise.TransportSession(send_key=b"\x09" * 32, recv_key=b"\x08" * 32, local_index=2, remote_index=1)
    assert wrong.open(framed) is None


def test_seal_counter_increments():
    a, _ = _fresh_session_pair()
    f0 = a.seal(b"first")
    f1 = a.seal(b"second")
    f2 = a.seal(b"third")
    c0 = struct.unpack_from("<Q", f0, 8)[0]
    c1 = struct.unpack_from("<Q", f1, 8)[0]
    c2 = struct.unpack_from("<Q", f2, 8)[0]
    assert (c0, c1, c2) == (0, 1, 2)


def test_seal_counter_distinct_ciphertext_for_same_payload():
    a, b = _fresh_session_pair()
    f0 = a.seal(b"repeat")
    f1 = a.seal(b"repeat")
    # different counters -> different ciphertext bodies
    assert f0[16:] != f1[16:]
    assert b.open(f0).startswith(b"repeat")
    assert b.open(f1).startswith(b"repeat")


def test_kdf_returns_n_distinct_32byte_outputs():
    key = b"\x07" * 32
    data = b"some input keying material"
    for n in (1, 2, 3):
        outs = noise._kdf(key, data, n)
        assert len(outs) == n
        assert all(len(o) == 32 for o in outs)
        assert len(set(outs)) == n  # all distinct


def test_kdf_deterministic():
    key = b"k" * 32
    a = noise._kdf(key, b"data", 3)
    b = noise._kdf(key, b"data", 3)
    assert a == b


def test_kdf_first_output_independent_of_n():
    key = b"k" * 32
    one = noise._kdf(key, b"data", 1)
    three = noise._kdf(key, b"data", 3)
    assert one[0] == three[0]


def test_hash_is_32_bytes():
    assert len(noise._hash(b"anything")) == 32


def test_mac_is_16_bytes():
    assert len(noise._mac(b"k" * 32, b"data")) == 16


def test_hmac_is_32_bytes():
    assert len(noise._hmac(b"k" * 32, b"data")) == 32


def test_public_from_private_matches_keypair():
    priv, pub = noise.x25519_keypair()
    assert noise.public_from_private(priv) == pub


def test_dh_is_symmetric():
    a_priv, a_pub = noise.x25519_keypair()
    b_priv, b_pub = noise.x25519_keypair()
    a = X25519PrivateKey.from_private_bytes(a_priv)
    b = X25519PrivateKey.from_private_bytes(b_priv)
    assert noise._dh(a, b_pub) == noise._dh(b, a_pub)


def test_tai64n_length_and_monotonic():
    t0 = noise._tai64n(1000.0)
    t1 = noise._tai64n(1000.5)
    t2 = noise._tai64n(1001.0)
    assert len(t0) == 12
    assert len(t1) == 12
    # strictly increasing for increasing input (big-endian encoding sorts)
    assert t0 < t1 < t2


def test_tai64n_encoding():
    # secs=0 -> label 0x400000000000000A, nanos=0
    t = noise._tai64n(0.0)
    label, nanos = struct.unpack(">QI", t)
    assert label == 0x400000000000000A
    assert nanos == 0


def test_aead_encrypt_decrypt_roundtrip():
    key = b"\x05" * 32
    ct = noise._aead_encrypt(key, 7, b"secret", b"aad")
    pt = noise._aead_decrypt(key, 7, ct, b"aad")
    assert pt == b"secret"
    # ciphertext carries a 16-byte tag
    assert len(ct) == len(b"secret") + 16


def test_aead_decrypt_wrong_aad_raises():
    import pytest

    key = b"\x05" * 32
    ct = noise._aead_encrypt(key, 0, b"secret", b"aad")
    with pytest.raises(Exception):
        noise._aead_decrypt(key, 0, ct, b"different")


def test_independent_handshakes_differ():
    i_priv, _ = noise.x25519_keypair()
    _, r_pub = noise.x25519_keypair()
    h1 = noise.Handshake(i_priv, r_pub)
    h2 = noise.Handshake(i_priv, r_pub)
    m1 = h1.create_initiation()
    m2 = h2.create_initiation()

    # different local sender indices (random per instance)
    assert h1.local_index != h2.local_index
    # different ephemeral public keys (bytes 8..40 of the initiation)
    assert m1[8:40] != m2[8:40]
    # whole messages differ
    assert m1 != m2


def test_keypair_generates_unique_keys():
    p1, pub1 = noise.x25519_keypair()
    p2, pub2 = noise.x25519_keypair()
    assert p1 != p2
    assert pub1 != pub2
    assert len(p1) == 32 and len(pub1) == 32


def test_consume_response_rejects_wrong_type():
    import pytest

    i_priv, _ = noise.x25519_keypair()
    _, r_pub = noise.x25519_keypair()
    hs = noise.Handshake(i_priv, r_pub)
    hs.create_initiation()
    bad = b"\x04" + b"\x00" * (noise.SIZE_RESPONSE - 1)  # transport type, not response
    with pytest.raises(ValueError):
        hs.consume_response(bad)


def test_consume_response_rejects_index_mismatch():
    import pytest

    i_priv, _ = noise.x25519_keypair()
    r_priv, r_pub = noise.x25519_keypair()
    hs = noise.Handshake(i_priv, r_pub)
    init_msg = hs.create_initiation()
    response, _, _, _ = _responder_handshake(init_msg, r_priv)
    bad = bytearray(response)
    struct.pack_into("<I", bad, 8, hs.local_index ^ 0xFFFFFFFF)  # wrong echoed receiver
    with pytest.raises(ValueError):
        hs.consume_response(bytes(bad))


def test_consume_response_rejects_too_short():
    import pytest

    i_priv, _ = noise.x25519_keypair()
    _, r_pub = noise.x25519_keypair()
    hs = noise.Handshake(i_priv, r_pub)
    hs.create_initiation()
    with pytest.raises(ValueError):
        hs.consume_response(b"\x02\x00\x00")


def test_consume_response_bad_transcript_raises_invalidtag():
    import pytest

    i_priv, _ = noise.x25519_keypair()
    r_priv, r_pub = noise.x25519_keypair()
    hs = noise.Handshake(i_priv, r_pub)
    init_msg = hs.create_initiation()
    response, _, _, _ = _responder_handshake(init_msg, r_priv)
    bad = bytearray(response)
    # enc_empty occupies bytes 44..60; flipping a byte breaks the transcript proof
    bad[50] ^= 0xFF
    with pytest.raises(Exception):
        hs.consume_response(bytes(bad))


def test_is_handshake_response():
    assert noise.is_handshake_response(b"\x02rest")
    assert not noise.is_handshake_response(b"\x04rest")
    assert not noise.is_handshake_response(b"")


def test_is_transport():
    assert noise.is_transport(b"\x04rest")
    assert not noise.is_transport(b"\x02rest")
    assert not noise.is_transport(b"")
