"""Tests for pure domain value objects in :mod:`telepy.domain.models`."""

import time

from telepy.domain import models


def test_endpoint_parse_ipv4_roundtrips():
    ep = models.Endpoint.parse("1.2.3.4:5")
    assert ep.host == "1.2.3.4"
    assert ep.port == 5
    assert isinstance(ep.port, int)
    assert str(ep) == "1.2.3.4:5"


def test_endpoint_parse_strips_ipv6_brackets():
    ep = models.Endpoint.parse("[fd37::2]:51820")
    assert ep.host == "fd37::2"
    assert ep.port == 51820
    assert isinstance(ep.port, int)
    # str reproduces a valid host:port form (host without brackets here).
    assert str(ep) == "fd37::2:51820"


def test_endpoint_parse_hostname():
    ep = models.Endpoint.parse("example.com:443")
    assert ep.host == "example.com"
    assert ep.port == 443


def test_endpoint_str_uses_fields_directly():
    ep = models.Endpoint(host="192.0.2.1", port=80)
    assert str(ep) == "192.0.2.1:80"


def test_endpoint_frozen_and_equal():
    a = models.Endpoint("192.0.2.1", 80)
    b = models.Endpoint("192.0.2.1", 80)
    assert a == b


def test_candidate_type_values():
    assert models.CandidateType.IFACE.value == "iface"
    assert models.CandidateType.REFLEX.value == "reflex"
    assert models.CandidateType.TURN.value == "turn"


def test_candidate_type_is_str_enum():
    # str-mixed enum: value equals the plain string.
    assert models.CandidateType.TURN == "turn"


def test_candidate_as_wire_shape():
    c = models.Candidate(type=models.CandidateType.REFLEX, addr="192.0.2.5:3478")
    assert c.as_wire() == {"type": "reflex", "addr": "192.0.2.5:3478"}


def test_candidate_as_wire_ipv6_addr():
    c = models.Candidate(type=models.CandidateType.IFACE, addr="[fd37::2]:51820")
    assert c.as_wire() == {"type": "iface", "addr": "[fd37::2]:51820"}


def test_ice_server_as_wire_full():
    s = models.IceServer(
        urls=("turn:turn.example.com:3478",),
        username="user",
        credential="secret",
    )
    assert s.as_wire() == {
        "urls": ["turn:turn.example.com:3478"],
        "username": "user",
        "credential": "secret",
    }


def test_ice_server_as_wire_defaults_empty_creds():
    s = models.IceServer(urls=("stun:stun.example.com:3478",))
    wire = s.as_wire()
    assert wire["urls"] == ["stun:stun.example.com:3478"]
    assert wire["username"] == ""
    assert wire["credential"] == ""
    assert isinstance(wire["urls"], list)


def test_peer_descriptor_as_wire_shape():
    cand = models.Candidate(type=models.CandidateType.IFACE, addr="192.0.2.1:1234")
    srv = models.IceServer(urls=("stun:stun.example.com:3478",))
    pd = models.PeerDescriptor(candidates=(cand,), ice_config=(srv,), is_master=True)
    assert pd.as_wire() == {
        "candidates": [{"type": "iface", "addr": "192.0.2.1:1234"}],
        "ice_config": [
            {
                "urls": ["stun:stun.example.com:3478"],
                "username": "",
                "credential": "",
            }
        ],
        "is_master": True,
    }


def test_peer_descriptor_defaults():
    pd = models.PeerDescriptor(candidates=())
    assert pd.ice_config == ()
    assert pd.is_master is False
    assert pd.as_wire() == {"candidates": [], "ice_config": [], "is_master": False}


def _creds(expiration_ms: int) -> models.AwsCredentials:
    return models.AwsCredentials(
        identity_id="id",
        access_key_id="AKIA",
        secret_key="secret",
        session_token="token",
        expiration_ms=expiration_ms,
    )


def test_aws_credentials_expired_unknown_is_false():
    assert _creds(0).expired is False


def test_aws_credentials_expired_past_is_true():
    past_ms = int((time.time() - 3600) * 1000)
    assert _creds(past_ms).expired is True


def test_aws_credentials_expired_future_is_false():
    future_ms = int((time.time() + 3600) * 1000)
    assert _creds(future_ms).expired is False


def test_aws_credentials_within_safety_margin_is_true():
    # ~30 s in the future is inside the 60 s skew -> treated as expired.
    near_ms = int((time.time() + 30) * 1000)
    assert _creds(near_ms).expired is True


def test_aws_credentials_just_beyond_margin_is_false():
    # ~120 s in the future is comfortably beyond the 60 s skew.
    safe_ms = int((time.time() + 120) * 1000)
    assert _creds(safe_ms).expired is False


def test_console_defaults():
    c = models.Console(id="abc:1", name="Dream Machine")
    assert c.id == "abc:1"
    assert c.name == "Dream Machine"
    assert c.model == ""
    assert c.ip == ""
    assert c.teleport_supported is True
    assert c.location == ""
    assert c.subnets == ()
    assert c.public_ip == ""


def test_console_with_fields():
    c = models.Console(
        id="abc:1",
        name="UDM",
        model="UDMPRO",
        ip="192.168.1.1",
        subnets=("192.168.1.0/24",),
        public_ip="203.0.113.1",
    )
    assert c.subnets == ("192.168.1.0/24",)
    assert c.public_ip == "203.0.113.1"


def test_tunnel_spec_defaults():
    kp = models.WgKeypair(private_key="priv==", public_key="pub==")
    ep = models.Endpoint("203.0.113.1", 51820)
    spec = models.TunnelSpec(
        keypair=kp,
        address="192.168.2.5",
        peer_pubkey="peer==",
        endpoint=ep,
        allowed_ips=("192.168.1.0/24",),
    )
    assert spec.listen_port == 0
    assert spec.dns == ()
    assert spec.keepalive == 5
    assert spec.tunnel_addr6 == ""
    assert spec.tunnel_mask6 == 0
    assert spec.allowed_ips == ("192.168.1.0/24",)
    assert spec.address == "192.168.2.5"


def test_wg_keypair_fields():
    kp = models.WgKeypair(private_key="priv==", public_key="pub==")
    assert kp.private_key == "priv=="
    assert kp.public_key == "pub=="


def test_ssh_target_defaults():
    t = models.SshTarget(host="192.168.1.1")
    assert t.host == "192.168.1.1"
    assert t.port == 22
    assert t.username == "root"


def test_ssh_target_overrides():
    t = models.SshTarget(host="192.168.1.1", port=2222, username="admin")
    assert t.port == 2222
    assert t.username == "admin"


def test_client_identity_fields():
    ci = models.ClientIdentity(client_id="cid", client_name="telepy")
    assert ci.client_id == "cid"
    assert ci.client_name == "telepy"
