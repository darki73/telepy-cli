"""White-box tests for telepy's native ICE/STUN wire-format helpers.

Exercises the pure STUN builders/parsers in
:mod:`telepy.adapters.ice.native` without opening any real network socket.
"""

import hashlib
import hmac
import socket
import struct

from telepy.adapters.ice import native
from telepy.domain.models import Endpoint

KEY = b"session-secret-ascii"


def _unpack_header(msg: bytes):
    """Return ``(msg_type, length, magic, txid)`` from a 20-byte STUN header."""
    mtype, length, magic = struct.unpack(">HHI", msg[0:8])
    txid = msg[8:20]
    return mtype, length, magic, txid


def test_with_integrity_header_shape():
    txid = bytes(range(12))
    attrs = b""
    msg = native._with_integrity(native._STUN_BINDING_REQUEST, txid, attrs, KEY)

    mtype, length, magic, got_txid = _unpack_header(msg)
    assert mtype == native._STUN_BINDING_REQUEST
    assert magic == native._STUN_MAGIC == 0x2112A442
    assert got_txid == txid
    # Length must account for the trailing MI attribute (4 TLV + 20 digest).
    assert length == len(attrs) + 24


def test_with_integrity_trailing_mi_attribute():
    txid = bytes(range(12))
    attrs = b""
    msg = native._with_integrity(native._STUN_BINDING_REQUEST, txid, attrs, KEY)

    # Whole message = 20 header + attrs + 4 MI-header + 20 digest.
    assert len(msg) == 20 + len(attrs) + 24
    mi = msg[20 + len(attrs) :]
    mi_type, mi_len = struct.unpack(">HH", mi[0:4])
    assert mi_type == native._ATTR_MESSAGE_INTEGRITY == 0x0008
    assert mi_len == 20
    assert len(mi[4:]) == 20  # HMAC-SHA1 is 20 bytes


def test_with_integrity_digest_matches_independent_hmac():
    txid = bytes(range(12))
    attrs = native._xor_mapped_address("203.0.113.7", 4242)
    msg = native._with_integrity(native._STUN_BINDING_SUCCESS, txid, attrs, KEY)

    embedded = msg[-20:]
    # The HMAC covers header + attrs (everything before the MI TLV).
    covered = msg[: 20 + len(attrs)]
    expected = hmac.new(KEY, covered, hashlib.sha1).digest()
    assert embedded == expected


def test_with_integrity_digest_depends_on_key():
    txid = bytes(range(12))
    a = native._with_integrity(native._STUN_BINDING_REQUEST, txid, b"", b"key-one")
    b = native._with_integrity(native._STUN_BINDING_REQUEST, txid, b"", b"key-two")
    assert a[-20:] != b[-20:]


def _wrap(attrs: bytes, mtype: int = native._STUN_BINDING_SUCCESS) -> bytes:
    """Wrap raw attributes in a minimal (unauthenticated) STUN message."""
    txid = bytes(range(12))
    return struct.pack(">HHI", mtype, len(attrs), native._STUN_MAGIC) + txid + attrs


def test_xor_mapped_roundtrip():
    attr = native._xor_mapped_address("198.51.100.23", 51820)
    ep = native._parse_xor_mapped(_wrap(attr))
    assert ep == Endpoint(host="198.51.100.23", port=51820)


def test_xor_mapped_is_actually_xored():
    # The on-the-wire port/addr must differ from the cleartext (proving the XOR
    # is applied), yet parse back to the original.
    attr = native._xor_mapped_address("10.0.0.1", 1234)
    # attr layout: type(2) len(2) | 0x00 fam(1) xport(2) xaddr(4)
    val = attr[4:]
    xport = struct.unpack(">H", val[2:4])[0]
    assert xport == 1234 ^ (native._STUN_MAGIC >> 16)
    assert xport != 1234
    ep = native._parse_xor_mapped(_wrap(attr))
    assert ep == Endpoint("10.0.0.1", 1234)


def test_parse_legacy_mapped_address():
    # MAPPED-ADDRESS (0x0001): plain (non-XOR) family/port/addr.
    port = 3478
    addr = socket.inet_aton("192.0.2.55")
    val = b"\x00\x01" + struct.pack(">H", port) + addr
    attr = struct.pack(">HH", 0x0001, len(val)) + val
    ep = native._parse_xor_mapped(_wrap(attr))
    assert ep == Endpoint(host="192.0.2.55", port=3478)


def test_parse_returns_none_without_address_attr():
    # A well-formed STUN message carrying only an unrelated attribute.
    other = struct.pack(">HH", native._ATTR_MESSAGE_INTEGRITY, 4) + b"\x00\x00\x00\x00"
    assert native._parse_xor_mapped(_wrap(other)) is None


def test_parse_returns_none_for_short_data():
    assert native._parse_xor_mapped(b"\x00\x01\x00\x00") is None


def test_parse_skips_padded_preceding_attribute():
    # An odd-length attribute (len=2) needs 2 bytes of padding; the parser must
    # honour the 4-byte alignment to land on the XOR-MAPPED attribute.
    pad_val = b"\xaa\xbb"  # 2 bytes -> 2 bytes padding
    padded = struct.pack(">HH", 0x8022, len(pad_val)) + pad_val + b"\x00\x00"
    xor = native._xor_mapped_address("203.0.113.9", 9999)
    ep = native._parse_xor_mapped(_wrap(padded + xor))
    assert ep == Endpoint(host="203.0.113.9", port=9999)


def test_binding_request_mi_returns_msg_and_txid():
    msg, txid = native._binding_request_mi(KEY)
    assert isinstance(msg, bytes)
    assert isinstance(txid, bytes)
    assert len(txid) == 12

    mtype, length, magic, got_txid = _unpack_header(msg)
    assert mtype == native._STUN_BINDING_REQUEST
    assert magic == native._STUN_MAGIC
    assert got_txid == txid


def test_binding_request_mi_has_valid_integrity():
    msg, _txid = native._binding_request_mi(KEY)
    covered = msg[:-24]  # everything before the MI TLV
    expected = hmac.new(KEY, covered, hashlib.sha1).digest()
    assert msg[-20:] == expected


def test_binding_request_mi_fresh_txid_each_call():
    _m1, t1 = native._binding_request_mi(KEY)
    _m2, t2 = native._binding_request_mi(KEY)
    assert t1 != t2


def test_binding_response_mi_echoes_txid_and_class():
    txid = bytes(range(12))
    msg = native._binding_response_mi(txid, "198.51.100.7", 5555, KEY)
    mtype, _length, magic, got_txid = _unpack_header(msg)
    assert mtype == native._STUN_BINDING_SUCCESS == 0x0101
    assert magic == native._STUN_MAGIC
    assert got_txid == txid


def test_binding_response_mi_carries_xor_mapped_and_valid_mi():
    txid = bytes(range(12))
    msg = native._binding_response_mi(txid, "198.51.100.7", 5555, KEY)

    # MESSAGE-INTEGRITY is valid.
    covered = msg[:-24]
    assert msg[-20:] == hmac.new(KEY, covered, hashlib.sha1).digest()

    # XOR-MAPPED-ADDRESS parses back to the echoed endpoint. _parse_xor_mapped
    # stops at the first address attribute, ahead of the MI attribute.
    ep = native._parse_xor_mapped(msg)
    assert ep == Endpoint(host="198.51.100.7", port=5555)


def test_stun_binding_request_is_plain():
    msg, txid = native._stun_binding_request()
    assert len(msg) == 20  # header only, no attributes
    mtype, length, magic, got_txid = _unpack_header(msg)
    assert mtype == native._STUN_BINDING_REQUEST
    assert length == 0
    assert magic == native._STUN_MAGIC
    assert got_txid == txid
    assert len(txid) == 12


def test_stun_binding_request_has_no_integrity():
    # A plain request carries no MI attribute, so the parser finds no address.
    msg, _txid = native._stun_binding_request()
    assert native._parse_xor_mapped(msg) is None


def test_stun_binding_request_fresh_txid_each_call():
    _m1, t1 = native._stun_binding_request()
    _m2, t2 = native._stun_binding_request()
    assert t1 != t2


def test_first_stun_picks_first_stun_url():
    from telepy.domain.models import IceServer

    servers = [
        IceServer(urls=("turn:turn.example.net:3478",)),
        IceServer(urls=("stun:stun.example.net:3478?transport=udp",)),
    ]
    ep = native._first_stun(servers)
    assert ep == Endpoint(host="stun.example.net", port=3478)


def test_first_stun_none_when_absent():
    from telepy.domain.models import IceServer

    assert native._first_stun([IceServer(urls=("turn:relay.example.net:3478",))]) is None


def test_traverse_without_gather_raises():
    from telepy.domain.errors import IceError
    from telepy.domain.models import ConnectResult

    agent = native.NativeIceAgent()
    result = ConnectResult(
        server_wg_pubkey="pk",
        client_ip="192.168.2.5",
        dns_addrs=(),
        remote_candidates=(),
    )
    try:
        agent.traverse(result, [], "secret")
    except IceError:
        pass
    else:
        raise AssertionError("expected IceError when gather() was not run first")


def test_release_is_idempotent():
    agent = native.NativeIceAgent()
    # No socket was ever opened; release must be a safe no-op, repeatable.
    agent.release()
    agent.release()
    assert agent._sock is None
