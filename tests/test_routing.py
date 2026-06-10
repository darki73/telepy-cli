"""Tests for pure route-planning logic in :mod:`telepy.application.routing`."""

from telepy.application import routing
from telepy.domain import models


def _console(cid: str, public_ip: str = "", subnets=()) -> models.Console:
    return models.Console(id=cid, name=cid, public_ip=public_ip, subnets=subnets)


def test_find_home_returns_matching_console():
    a = _console("a", public_ip="203.0.113.10")
    b = _console("b", public_ip="198.51.100.20")
    assert routing.find_home([a, b], "198.51.100.20") is b


def test_find_home_returns_first_match():
    a = _console("a", public_ip="203.0.113.10")
    b = _console("b", public_ip="203.0.113.10")
    assert routing.find_home([a, b], "203.0.113.10") is a


def test_find_home_no_match_returns_none():
    a = _console("a", public_ip="203.0.113.10")
    assert routing.find_home([a], "192.0.2.99") is None


def test_find_home_empty_consoles_returns_none():
    assert routing.find_home([], "203.0.113.10") is None


def test_find_home_empty_public_ip_returns_none():
    a = _console("a", public_ip="203.0.113.10")
    assert routing.find_home([a], "") is None


def test_find_home_ignores_consoles_without_public_ip():
    a = _console("a", public_ip="")
    # An empty target public_ip is rejected up front, but even a non-empty
    # query must not match a console whose own public_ip is blank.
    assert routing.find_home([a], "203.0.113.10") is None


def test_nets_parses_valid_drops_invalid():
    nets = routing._nets(("192.0.2.0/24", "not-a-cidr", "198.51.100.0/24"))
    assert len(nets) == 2
    assert str(nets[0]) == "192.0.2.0/24"
    assert str(nets[1]) == "198.51.100.0/24"


def test_nets_non_strict_host_bits():
    # strict=False means host bits set on the network are tolerated.
    nets = routing._nets(("192.0.2.5/24",))
    assert len(nets) == 1
    assert str(nets[0]) == "192.0.2.0/24"


def test_safe_routes_no_overlap_keeps_all():
    targets = ("192.0.2.0/24", "198.51.100.0/24")
    homes = ("10.0.0.0/24",)
    assert routing.safe_routes(targets, homes) == targets


def test_safe_routes_exact_overlap_dropped():
    targets = ("192.0.2.0/24", "198.51.100.0/24")
    homes = ("192.0.2.0/24",)
    assert routing.safe_routes(targets, homes) == ("198.51.100.0/24",)


def test_safe_routes_target_contained_in_home_dropped():
    # Target /28 sits inside the home /24 -> overlaps -> dropped.
    targets = ("192.0.2.16/28",)
    homes = ("192.0.2.0/24",)
    assert routing.safe_routes(targets, homes) == ()


def test_safe_routes_target_contains_home_dropped():
    # Home /28 sits inside the target /24 -> overlaps either direction -> dropped.
    targets = ("192.0.2.0/24",)
    homes = ("192.0.2.16/28",)
    assert routing.safe_routes(targets, homes) == ()


def test_safe_routes_preserves_order():
    targets = ("198.51.100.0/24", "192.0.2.0/24", "203.0.113.0/24")
    homes = ("192.0.2.0/24",)
    assert routing.safe_routes(targets, homes) == ("198.51.100.0/24", "203.0.113.0/24")


def test_safe_routes_empty_home_keeps_all():
    targets = ("192.0.2.0/24", "198.51.100.0/24")
    assert routing.safe_routes(targets, ()) == targets


def test_safe_routes_empty_targets():
    assert routing.safe_routes((), ("192.0.2.0/24",)) == ()


def test_safe_routes_skips_malformed_target():
    targets = ("not-a-cidr", "192.0.2.0/24")
    homes = ("10.0.0.0/24",)
    # Malformed target dropped; valid non-overlapping one kept.
    assert routing.safe_routes(targets, homes) == ("192.0.2.0/24",)


def test_safe_routes_malformed_home_is_ignored():
    # A malformed home CIDR is silently dropped, so it cannot mask a target.
    targets = ("192.0.2.0/24",)
    homes = ("bogus",)
    assert routing.safe_routes(targets, homes) == ("192.0.2.0/24",)


def test_safe_routes_returns_tuple():
    assert isinstance(routing.safe_routes(("192.0.2.0/24",), ()), tuple)


def test_in_routes_ip_inside_single_route():
    assert routing.in_routes("192.0.2.5", ("192.0.2.0/24",)) is True


def test_in_routes_ip_outside_route():
    assert routing.in_routes("198.51.100.5", ("192.0.2.0/24",)) is False


def test_in_routes_multiple_routes_match_second():
    routes = ("192.0.2.0/24", "198.51.100.0/24")
    assert routing.in_routes("198.51.100.42", routes) is True


def test_in_routes_multiple_routes_no_match():
    routes = ("192.0.2.0/24", "198.51.100.0/24")
    assert routing.in_routes("203.0.113.1", routes) is False


def test_in_routes_empty_routes_is_false():
    assert routing.in_routes("192.0.2.5", ()) is False


def test_in_routes_unparseable_ip_is_false():
    assert routing.in_routes("not-an-ip", ("192.0.2.0/24",)) is False


def test_in_routes_boundary_network_and_broadcast():
    routes = ("192.0.2.0/24",)
    assert routing.in_routes("192.0.2.0", routes) is True
    assert routing.in_routes("192.0.2.255", routes) is True


def test_in_routes_ipv6():
    assert routing.in_routes("fd37::2", ("fd37::/64",)) is True
    assert routing.in_routes("fd38::2", ("fd37::/64",)) is False
