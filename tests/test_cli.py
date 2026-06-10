"""Tests for the telepy CLI argument layer (:mod:`telepy.cli`).

Covers ``build_parser`` wiring, ``_pick_console`` resolution/interactive pick,
and ``_settings`` construction. No network, no subprocess, no real consoles -
the ``Telepy`` facade is replaced by tiny fakes.
"""

import types

from telepy import cli
from telepy.settings import DEFAULT_SERVICE_JSON, Settings


def _console(cid, name, ip="10.0.0.1", location=""):
    """A minimal stand-in for :class:`telepy.domain.models.Console`."""
    return types.SimpleNamespace(id=cid, name=name, ip=ip, location=location)


def test_parser_ls():
    args = cli.build_parser().parse_args(["ls"])
    assert args.cmd == "ls"
    assert args.func is cli.cmd_ls


def test_parser_ssh_with_command():
    args = cli.build_parser().parse_args(["ssh", "My Console", "--", "uptime"])
    assert args.func is cli.cmd_ssh
    assert args.console == "My Console"
    # The trailing "-- command" is captured into `command`; main() strips "--".
    assert "uptime" in args.command


def test_main_strips_leading_double_dash(monkeypatch):
    # main() removes a leading "--" from the command list before dispatch.
    captured = {}

    def fake_ssh(args):
        captured["command"] = args.command
        return 0

    monkeypatch.setattr(cli, "cmd_ssh", fake_ssh)
    # Rebuild parser so set_defaults picks up the patched func.
    rc = cli.main(["ssh", "My Console", "--", "uptime"])
    assert rc == 0
    assert captured["command"] == ["uptime"]


def test_parser_ssh_interactive_shell_no_command():
    args = cli.build_parser().parse_args(["ssh", "My Console"])
    assert args.console == "My Console"
    assert args.command == []


def test_parser_ssh_key_flag():
    args = cli.build_parser().parse_args(["ssh", "C", "-i", "/tmp/id_ed25519"])
    assert args.key == "/tmp/id_ed25519"


def test_parser_http():
    args = cli.build_parser().parse_args(["http", "https://10.0.0.1/", "--console", "My Console"])
    assert args.func is cli.cmd_http
    assert args.url == "https://10.0.0.1/"
    assert args.console == "My Console"
    assert args.method == "GET"  # default
    assert args.verify is False
    assert args.show_headers is False


def test_parser_http_method_and_verify():
    args = cli.build_parser().parse_args(
        ["http", "https://10.0.0.1/", "--method", "POST", "--verify", "--show-headers"]
    )
    assert args.method == "POST"
    assert args.verify is True
    assert args.show_headers is True


def test_parser_proxy():
    args = cli.build_parser().parse_args(["proxy", "--port", "1080"])
    assert args.func is cli.cmd_proxy
    assert args.port == 1080
    assert args.bind == "127.0.0.1"  # default
    assert args.console is None


def test_parser_tunnel_full():
    args = cli.build_parser().parse_args(["tunnel", "--full"])
    assert args.func is cli.cmd_tunnel
    assert args.full is True
    assert args.mtu == 1380  # default
    assert args.route is None


def test_parser_tunnel_routes_repeatable():
    args = cli.build_parser().parse_args(["tunnel", "C", "--route", "10.0.0.0/24", "--route", "10.1.0.0/24"])
    assert args.route == ["10.0.0.0/24", "10.1.0.0/24"]
    assert args.full is False


def test_parser_up():
    args = cli.build_parser().parse_args(["up", "My Console", "--route", "10.0.0.0/24"])
    assert args.func is cli.cmd_up
    assert args.console == "My Console"
    assert args.route == ["10.0.0.0/24"]


def test_parser_requires_subcommand():
    import pytest

    with pytest.raises(SystemExit):
        cli.build_parser().parse_args([])


class _FakeDirectory:
    def __init__(self, by_arg):
        self._by_arg = by_arg
        self.resolved = []

    def resolve(self, console_arg):
        self.resolved.append(console_arg)
        return self._by_arg[console_arg]


class _FakeContainer:
    def __init__(self, directory):
        self.directory = directory


class _FakeTp:
    def __init__(self, consoles, directory):
        self._consoles = consoles
        self.container = _FakeContainer(directory)

    def list_consoles(self):
        return list(self._consoles)


def test_pick_console_explicit_resolves_via_directory():
    target = _console("c1", "Alpha")
    directory = _FakeDirectory({"Alpha": target})
    tp = _FakeTp([target, _console("c2", "Beta")], directory)

    picked = cli._pick_console(tp, "Alpha")
    assert picked is target
    assert directory.resolved == ["Alpha"]


def test_pick_console_hides_home_and_prompts(monkeypatch):
    home = _console("home", "HomeConsole", ip="10.9.0.1")
    other = _console("away", "AwayConsole", ip="10.8.0.1")
    directory = _FakeDirectory({})
    tp = _FakeTp([home, other], directory)

    # Pretend we are physically behind `home`.
    from telepy.adapters import netinfo
    from telepy.application import routing

    monkeypatch.setattr(netinfo, "fetch_public_ip", lambda: "203.0.113.1")
    monkeypatch.setattr(routing, "find_home", lambda consoles, ip: home)

    # Only one pickable console remains after hiding home -> chosen directly,
    # no input needed. Guard against accidental prompting.
    monkeypatch.setattr("builtins.input", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no prompt expected")))
    picked = cli._pick_console(tp, None)
    assert picked is other


def test_pick_console_prompts_among_multiple(monkeypatch):
    home = _console("home", "HomeConsole")
    a = _console("a", "Alpha")
    b = _console("b", "Beta")
    tp = _FakeTp([home, a, b], _FakeDirectory({}))

    from telepy.adapters import netinfo
    from telepy.application import routing

    monkeypatch.setattr(netinfo, "fetch_public_ip", lambda: "203.0.113.1")
    monkeypatch.setattr(routing, "find_home", lambda consoles, ip: home)
    # Pick the second pickable console (Beta).
    monkeypatch.setattr("builtins.input", lambda *a, **k: "2")

    picked = cli._pick_console(tp, None)
    assert picked is b


def test_pick_console_no_home_lists_all(monkeypatch):
    a = _console("a", "Alpha")
    b = _console("b", "Beta")
    tp = _FakeTp([a, b], _FakeDirectory({}))

    from telepy.adapters import netinfo
    from telepy.application import routing

    monkeypatch.setattr(netinfo, "fetch_public_ip", lambda: "198.51.100.5")
    monkeypatch.setattr(routing, "find_home", lambda consoles, ip: None)
    monkeypatch.setattr("builtins.input", lambda *a, **k: "1")

    picked = cli._pick_console(tp, None)
    assert picked is a


def test_pick_console_home_lookup_failure_is_swallowed(monkeypatch):
    # If fetch_public_ip raises, home is None and all consoles are pickable.
    a = _console("a", "Alpha")
    b = _console("b", "Beta")
    tp = _FakeTp([a, b], _FakeDirectory({}))

    from telepy.adapters import netinfo

    def boom():
        raise RuntimeError("no network")

    monkeypatch.setattr(netinfo, "fetch_public_ip", boom)
    monkeypatch.setattr("builtins.input", lambda *a, **k: "2")

    picked = cli._pick_console(tp, None)
    assert picked is b


def _args(**kw):
    base = dict(service_json=None, user=None, key=None, ask_pass=False)
    base.update(kw)
    return types.SimpleNamespace(**base)


def test_settings_defaults():
    s = cli._settings(_args())
    assert isinstance(s, Settings)
    assert s.service_json == DEFAULT_SERVICE_JSON
    assert s.ssh_username == "root"
    assert s.ssh_key is None


def test_settings_honors_user_and_key():
    s = cli._settings(_args(user="alice", key="/tmp/id_rsa"))
    assert s.ssh_username == "alice"
    assert s.ssh_key == "/tmp/id_rsa"


def test_settings_honors_service_json():
    s = cli._settings(_args(service_json="/etc/wifiman/service.json"))
    assert s.service_json == "/etc/wifiman/service.json"


def test_settings_ask_pass_prompts(monkeypatch):
    import getpass

    monkeypatch.setattr(getpass, "getpass", lambda *a, **k: "s3cret")
    s = cli._settings(_args(ask_pass=True))
    assert s.ssh_password == "s3cret"


def test_settings_no_ask_pass_leaves_password_unset():
    s = cli._settings(_args())
    assert s.ssh_password is None
