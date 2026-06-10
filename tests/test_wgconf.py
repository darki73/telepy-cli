"""Tests for WireGuard .conf rendering (render_conf)."""

from __future__ import annotations

from telepy.adapters.wireguard.base import render_conf
from telepy.domain.models import Endpoint, TunnelSpec, WgKeypair


def _keypair() -> WgKeypair:
    return WgKeypair(private_key="PRIV_B64==", public_key="PUB_B64==")


def _spec(**overrides) -> TunnelSpec:
    base = dict(
        keypair=_keypair(),
        address="192.168.2.5",
        peer_pubkey="PEER_PUB_B64==",
        endpoint=Endpoint(host="203.0.113.7", port=51820),
        allowed_ips=("192.168.1.0/24", "192.168.2.0/24"),
    )
    base.update(overrides)
    return TunnelSpec(**base)


def _section(conf: str, header: str) -> str:
    """Return the lines belonging to a given [Section] header."""
    lines = conf.splitlines()
    start = lines.index(header)
    out = []
    for line in lines[start + 1 :]:
        if line.startswith("[") and line.endswith("]"):
            break
        out.append(line)
    return "\n".join(out)


def test_basic_sections_present():
    conf = render_conf(_spec())
    assert "[Interface]" in conf
    assert "[Peer]" in conf
    assert "PrivateKey = PRIV_B64==" in conf
    assert "PublicKey = PEER_PUB_B64==" in conf


def test_interface_address_is_v4_slash_32():
    conf = render_conf(_spec())
    assert "Address = 192.168.2.5/32" in conf


def test_endpoint_rendered_from_endpoint_str():
    conf = render_conf(_spec())
    assert "Endpoint = 203.0.113.7:51820" in conf


def test_allowed_ips_lists_split_routes_only():
    conf = render_conf(_spec())
    assert "AllowedIPs = 192.168.1.0/24, 192.168.2.0/24" in conf
    assert "0.0.0.0/0" not in conf


def test_persistent_keepalive_default():
    conf = render_conf(_spec())
    assert "PersistentKeepalive = 5" in conf


def test_persistent_keepalive_custom():
    conf = render_conf(_spec(keepalive=25))
    assert "PersistentKeepalive = 25" in conf


def test_listen_port_omitted_when_zero():
    conf = render_conf(_spec(listen_port=0))
    assert "ListenPort" not in conf


def test_listen_port_emitted_when_set():
    conf = render_conf(_spec(listen_port=49200))
    assert "ListenPort = 49200" in conf


def test_dns_omitted_when_empty():
    conf = render_conf(_spec())
    assert "DNS" not in conf


def test_dns_emitted_when_set():
    conf = render_conf(_spec(dns=("10.0.0.1", "10.0.0.2")))
    assert "DNS = 10.0.0.1, 10.0.0.2" in conf


def test_ipv6_address_appended():
    conf = render_conf(_spec(tunnel_addr6="fd37::2", tunnel_mask6=64))
    assert "Address = 192.168.2.5/32, fd37::2/64" in conf


def test_no_ipv6_when_addr6_empty():
    conf = render_conf(_spec())
    addr_line = next(line for line in conf.splitlines() if line.startswith("Address ="))
    assert addr_line == "Address = 192.168.2.5/32"


def test_listen_port_is_in_interface_section_not_peer():
    conf = render_conf(_spec(listen_port=49200))
    interface = _section(conf, "[Interface]")
    peer = _section(conf, "[Peer]")
    assert "ListenPort = 49200" in interface
    assert "ListenPort" not in peer
    assert "AllowedIPs" in peer
    assert "AllowedIPs" not in interface
