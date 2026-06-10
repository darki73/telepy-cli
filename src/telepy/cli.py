"""``telepy`` command-line entrypoint (stdlib argparse, zero extra deps).

Architectural role: the CLI layer. It parses arguments, assembles a
:class:`Settings` from flags/prompts, and dispatches to the :class:`Telepy`
facade - it contains no protocol logic of its own.

Commands split into two modes:

* **Mode B (no admin)** - ``ssh``, ``proxy``, ``http`` run over a userspace
  tunnel and need no elevation.
* **Mode A (needs admin/root)** - ``up`` and ``tunnel`` create a real network
  adapter and routes via the WireGuard controller.

Example usage::

    telepy ls
    telepy ssh "My Console"                  # interactive shell
    telepy ssh "My Console" -- uptime        # run a command
    telepy up "My Console"                   # bring tunnel up, hold until Ctrl-C
"""

from __future__ import annotations

import argparse
import sys

from .domain.errors import TelepyError
from .facade import Telepy
from .settings import Settings


def _add_common(p: argparse.ArgumentParser) -> None:
    """Attach the flags shared by most subcommands (creds source, SSH user)."""
    p.add_argument("--service-json", help="path to WiFiman service.json (creds source)")
    p.add_argument("--user", help="SSH username (default: root)")


def _settings(args) -> Settings:
    """Build a :class:`Settings` from parsed args, prompting for a password
    when ``--ask-pass`` is set."""
    import getpass

    s = Settings()
    if getattr(args, "service_json", None):
        s.service_json = args.service_json
    if getattr(args, "user", None):
        s.ssh_username = args.user
    if getattr(args, "key", None):
        s.ssh_key = args.key
    if getattr(args, "ask_pass", False):
        s.ssh_password = getpass.getpass("SSH password: ")
    return s


def _resolve_routing(tp, args):
    """Decide routes + SSH host: explicit --route wins; else auto-subtract the
    subnets of the site we're behind; --interactive lets the user choose."""
    from .application.routing import in_routes

    if args.route:
        return tuple(args.route), args.host

    plan = tp.plan_routing(args.console)
    target, home, safe, excluded = plan["target"], plan["home"], plan["safe"], plan["excluded"]

    if getattr(args, "interactive", False):
        where = f"{home.name} (public {plan['public_ip']})" if home else f"unknown ({plan['public_ip']})"
        print(f"you are behind: {where}", file=sys.stderr)
        subs = list(target.subnets)
        for i, s in enumerate(subs, 1):
            tag = "EXCLUDED (overlaps your site)" if s in excluded else "safe"
            print(f"  [{i}] {s:18} {tag}", file=sys.stderr)
        default = ",".join(str(i) for i, s in enumerate(subs, 1) if s not in excluded)
        sel = input(f"route which? comma-sep [safe={default}]: ").strip() or default
        idxs = [int(x) for x in sel.replace(" ", "").split(",") if x.isdigit()]
        routes = tuple(subs[i - 1] for i in idxs if 1 <= i <= len(subs))
        host = args.host or input(f"SSH host [{target.ip}]: ").strip() or target.ip
        return routes, host

    if excluded:
        hn = home.name if home else "your current site"
        print(
            f"note: excluded {list(excluded)} (overlap {hn}); routing {list(safe)}. "
            f"Use --route to override or --interactive to choose.",
            file=sys.stderr,
        )
    host = args.host or target.ip
    if not in_routes(host, safe):
        print(
            f"warning: SSH host {host} is not inside the routed subnets {list(safe)} - "
            f"pass --host <ip on a routed, non-overlapping subnet>.",
            file=sys.stderr,
        )
    return (safe or None), host


def cmd_ls(args) -> int:
    """``ls`` - list the account's consoles with SSH IP, status, and subnets."""
    tp = Telepy(_settings(args))
    for c in tp.list_consoles():
        flag = "" if c.teleport_supported else "  (offline)"
        print(f"{c.name:18} ssh={c.ip:15}{flag}")
        if c.subnets:
            print(f"    subnets: {', '.join(c.subnets)}")
    return 0


def _pick_console(tp, console_arg):
    """Resolve --console, or list consoles (minus the one we're behind) to pick."""
    consoles = tp.list_consoles()
    if console_arg:
        return tp.container.directory.resolve(console_arg)
    try:
        from .adapters.netinfo import fetch_public_ip
        from .application.routing import find_home

        home = find_home(consoles, fetch_public_ip())
    except Exception:
        home = None
    pickable = [c for c in consoles if not (home and c.id == home.id)] or consoles
    if len(pickable) == 1:
        return pickable[0]
    if home:
        print(f"(you are behind {home.name} - hidden)", file=sys.stderr)
    print("Select a console:", file=sys.stderr)
    for i, c in enumerate(pickable, 1):
        loc = f"  - {c.location}" if getattr(c, "location", "") else ""
        print(f"  [{i}] {c.name}{loc}", file=sys.stderr)
    raw = input(f"console [1-{len(pickable)}]: ").strip() or "1"
    idx = int(raw) if raw.isdigit() and 1 <= int(raw) <= len(pickable) else 1
    return pickable[idx - 1]


def cmd_ssh(args) -> int:
    """``ssh`` - open a no-admin userspace tunnel and SSH into a console host.

    Resolves the target console (``--console`` or interactive pick), the SSH
    ``--username``/``--host`` (prompting with sensible defaults), and the auth
    material (``-i/--key``, else ``TELEPY_SSH_PASSWORD`` or a prompt). With a
    trailing ``-- <command>`` it runs that command and returns its exit code;
    otherwise it drops into an interactive shell.
    """
    import getpass
    import os

    tp = Telepy(_settings(args))
    console = _pick_console(tp, args.console)
    user = args.username or args.user or input("username [root]: ").strip() or "root"
    host = args.host or input(f"host [{console.ip}]: ").strip() or console.ip
    key = args.key
    password = None
    if not key:
        password = os.environ.get("TELEPY_SSH_PASSWORD")
        if not password:
            password = getpass.getpass(f"password for {user}@{host}: ")
    print(f"connecting to {console.name} (userspace, no admin)…", file=sys.stderr)
    with tp.open(console.id, username=user, key_filename=key, password=password) as t:
        print(f"tunnel up (client {t.client_ip}); ssh {user}@{host}", file=sys.stderr)
        if args.command:
            rc, out, err = t.ssh(" ".join(args.command), host=host)
            if out:
                sys.stdout.write(out)
            if err:
                sys.stderr.write(err)
            return rc
        return t.shell(host=host)


def cmd_proxy(args) -> int:
    """``proxy`` - run a local SOCKS5 proxy into a console LAN (no admin).

    Brings up a userspace tunnel and serves SOCKS5 on ``--bind``:``--port``,
    holding until Ctrl-C. Point a browser or ``curl --socks5`` at it to reach
    LAN hosts behind the console.
    """
    import time

    tp = Telepy(_settings(args))
    console = _pick_console(tp, args.console)
    print(f"connecting to {console.name} (userspace, no admin)…", file=sys.stderr)
    with tp.open(console.id) as t:
        srv = t.serve_socks(bind=args.bind, port=args.port)
        print(f"SOCKS5 proxy up: {args.bind}:{srv.port}  ->  {console.name} LAN")
        print(f"  e.g.  curl --socks5 {args.bind}:{srv.port} http://{console.ip}/")
        print("  point your browser's SOCKS5 host/port here. Ctrl-C to stop.")
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            print("\nstopping…", file=sys.stderr)
        finally:
            srv.stop()
    return 0


def cmd_http(args) -> int:
    """``http`` - make a one-off HTTP(S) request to a console LAN host (no admin).

    Tunnels the request through a userspace session. TLS verification is off by
    default (``--verify`` to enable) since console certificates are self-signed.
    The response body goes to stdout; status (and ``--show-headers``) to stderr.
    """
    tp = Telepy(_settings(args))
    console = _pick_console(tp, args.console)
    print(f"connecting to {console.name}…", file=sys.stderr)
    with tp.open(console.id) as t:
        status, headers, body = t.request(args.url, method=args.method, verify=args.verify)
        print(f"HTTP {status}", file=sys.stderr)
        if args.show_headers:
            for k, v in headers.items():
                print(f"{k}: {v}", file=sys.stderr)
        sys.stdout.buffer.write(body)
        if body and not body.endswith(b"\n"):
            sys.stdout.write("\n")
    return 0


def cmd_tunnel(args) -> int:
    """``tunnel`` - system-wide split tunnel via a TUN device (needs admin/root).

    Routes are chosen by precedence: ``--full`` (all traffic, ``0.0.0.0/0``)
    over explicit ``--route`` CIDRs over the auto-derived safe split set. Brings
    the TUN up and holds until Ctrl-C; exits with an admin/root hint if the
    adapter cannot be created.
    """
    import time

    tp = Telepy(_settings(args))
    console = _pick_console(tp, args.console)
    if args.full:
        routes: list[str] = []
    elif args.route:
        routes = list(args.route)
    else:
        plan = tp.plan_routing(console.id)
        routes = list(plan["safe"])
        if plan["excluded"]:
            hn = plan["home"].name if plan["home"] else "your current site"
            print(
                f"note: excluded {list(plan['excluded'])} (overlaps {hn}); routing {routes}. Use --route to override.",
                file=sys.stderr,
            )
    mode = "FULL - ALL traffic via the console" if args.full else f"routes {routes}"
    print(f"connecting to {console.name} ({mode})…", file=sys.stderr)
    try:
        sess = tp.container.open_tunnel(console.id, routes=routes, full=args.full, mtu=args.mtu)
    except OSError as e:
        print(f"error: could not bring up the TUN: {e}", file=sys.stderr)
        print(
            "`telepy tunnel` needs admin/root (it creates a network adapter + routes). "
            "Run elevated, or use `telepy ssh/http/proxy` which need no admin.",
            file=sys.stderr,
        )
        return 1
    with sess:
        print(
            f"tunnel up: {console.name} @ client {sess.client_ip}. {mode}.\n"
            f"any app on this machine can now reach the LAN. Ctrl-C to disconnect."
        )
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            print("\ndisconnecting…", file=sys.stderr)
    return 0


def cmd_clean(args) -> int:
    """Remove leftover telepy WireGuard tunnels (no auth needed)."""
    from .composition import _default_wireguard

    wg = _default_wireguard(_settings(args))
    existing = wg.list_tunnels() if hasattr(wg, "list_tunnels") else []
    if not existing:
        print("no telepy tunnels present.")
        return 0
    print(f"found: {existing}")
    removed = wg.remove_stale()
    print(f"removed {len(removed)}: {removed}" if removed else "nothing removed (need admin to uninstall services?).")
    return 0


def cmd_login(args) -> int:
    """``login`` - UI SSO login (+MFA) that caches a session for headless use.

    Prompts for the UI account email/password and an MFA factor (a 6-digit TOTP
    code, or push approval if the code is left blank), then mints AWS credentials
    to confirm the session works. Subsequent commands then run without WiFiman.
    """
    import getpass

    from .adapters.credentials.session_store import SessionStore
    from .adapters.credentials.sso import UiSsoClient
    from .settings import CloudConfig

    cloud = CloudConfig.fetch()
    client = UiSsoClient(cloud.api_gateway_ui + "/create-credentials", SessionStore())
    user = args.user or input("UI account email: ").strip()
    pw = getpass.getpass("UI password (hidden): ")
    code = input("6-digit MFA code (or press Enter to approve via phone push): ").strip()
    if code:
        client.login(user, pw, totp=code)
    else:
        print("waiting for push approval - tap 'Yes, that's me' in the UI app…")
        client.login(user, pw, use_push=True)
    creds = client.create_credentials()  # confirm the session mints AWS creds
    print(f"login OK - session cached; AWS creds mint for identity {creds.identity_id}.")
    print("you can now run `telepy ls` / `telepy ssh` without WiFiman.")
    return 0


def cmd_up(args) -> int:
    """``up`` - bring the split tunnel up via the facade and hold it open.

    Resolves routes and SSH host through :func:`_resolve_routing` (explicit
    ``--route`` wins, else the auto/interactive safe split set), then holds the
    session until Ctrl-C.
    """
    import time

    tp = Telepy(_settings(args))
    routes, host = _resolve_routing(tp, args)
    with tp.connect(args.console, routes=routes, host=host) as s:
        print(
            f"tunnel up: {s.console.name} @ {s.reachable_host} "
            f"(routes {', '.join(s.allowed_ips)}). Ctrl-C to disconnect."
        )
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            print("\ndisconnecting…")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construct the argparse parser with every subcommand and its flags."""
    parser = argparse.ArgumentParser(prog="telepy", description="Standalone UniFi Teleport client (split-tunnel + SSH)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ls = sub.add_parser("ls", help="list consoles")
    _add_common(p_ls)
    p_ls.set_defaults(func=cmd_ls)

    p_ssh = sub.add_parser("ssh", help="SSH into a console host over a no-admin userspace tunnel")
    _add_common(p_ssh)
    p_ssh.add_argument("console", nargs="?", help="console name or connectionId (omit to pick interactively)")
    p_ssh.add_argument("--username", help="SSH username (default: prompt, then root)")
    p_ssh.add_argument("--host", help="target host IP on the console LAN (default: prompt, then console gateway)")
    p_ssh.add_argument("-i", "--key", help="SSH private key file (else password)")
    p_ssh.add_argument("command", nargs="*", help="command after `--` (omit for interactive shell)")
    p_ssh.set_defaults(func=cmd_ssh)

    p_up = sub.add_parser("up", help="bring the split tunnel up and hold it")
    _add_common(p_up)
    p_up.add_argument("console", help="console name or connectionId")
    p_up.add_argument("--route", action="append", metavar="CIDR", help="subnet to route over WG (repeatable)")
    p_up.add_argument("--host", help="SSH/probe target IP")
    p_up.add_argument("--key", help="SSH private key file")
    p_up.add_argument("--ask-pass", action="store_true", help="prompt for SSH password")
    p_up.add_argument("-i", "--interactive", action="store_true", help="choose subnets interactively")
    p_up.set_defaults(func=cmd_up)

    p_proxy = sub.add_parser("proxy", help="local SOCKS5 proxy into a console LAN (no admin)")
    _add_common(p_proxy)
    p_proxy.add_argument("console", nargs="?", help="console name or connectionId (omit to pick interactively)")
    p_proxy.add_argument("--bind", default="127.0.0.1", help="listen address (default 127.0.0.1)")
    p_proxy.add_argument("--port", type=int, default=1080, help="listen port (default 1080)")
    p_proxy.set_defaults(func=cmd_proxy)

    p_http = sub.add_parser("http", help="one-off HTTP(S) request to a console LAN host (no admin)")
    _add_common(p_http)
    p_http.add_argument("url", help="e.g. https://10.13.0.1/ or 10.13.0.1:8443/path")
    p_http.add_argument("--console", help="console name or connectionId (omit to pick)")
    p_http.add_argument("--method", default="GET", help="HTTP method (default GET)")
    p_http.add_argument(
        "--verify", action="store_true", help="verify TLS cert (default off; console certs are self-signed)"
    )
    p_http.add_argument("--show-headers", action="store_true", help="print response headers to stderr")
    p_http.set_defaults(func=cmd_http)

    p_tunnel = sub.add_parser("tunnel", help="system-wide split tunnel via a TUN device (needs admin/root)")
    _add_common(p_tunnel)
    p_tunnel.add_argument("console", nargs="?", help="console name or connectionId (omit to pick interactively)")
    p_tunnel.add_argument(
        "--route", action="append", metavar="CIDR", help="subnet to route (repeatable; overrides the auto split set)"
    )
    p_tunnel.add_argument(
        "--full", action="store_true", help="route ALL traffic (0.0.0.0/0) like WiFiman - drops split tunneling"
    )
    p_tunnel.add_argument("--mtu", type=int, default=1380, help="TUN MTU (default 1380)")
    p_tunnel.set_defaults(func=cmd_tunnel)

    p_login = sub.add_parser("login", help="UI SSO login (+MFA); caches session for headless use")
    p_login.add_argument("--user", help="UI account email")
    p_login.set_defaults(func=cmd_login)

    p_clean = sub.add_parser("clean", help="remove leftover telepy WireGuard tunnels")
    p_clean.set_defaults(func=cmd_clean)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Parse ``argv``, dispatch to the selected command, and return its exit code.

    Maps Ctrl-C to exit code 130 and any :class:`TelepyError` to a one-line
    error on stderr with exit code 1.
    """
    args = build_parser().parse_args(argv)
    # strip a leading "--" from REMAINDER
    if getattr(args, "command", None) and args.command and args.command[0] == "--":
        args.command = args.command[1:]
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\ninterrupted.", file=sys.stderr)
        return 130
    except TelepyError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
