"""SSH adapter over paramiko - one-shot exec and interactive shell sessions.

Architectural role: an adapter on the `SshClient` port. Once ICE/WireGuard has
established a path to the remote console, this adapter opens an SSH connection
over that tunnel to run commands or attach a terminal. It wraps paramiko's
transport in a context-managed session and provides a portable interactive
loop (POSIX `select`; threaded I/O on Windows).

Security: host keys are auto-added (AutoAddPolicy) because the tunnel endpoint
is reached over an already-authenticated path rather than a trusted DNS name;
callers requiring strict host-key verification should layer it on top.
"""

from __future__ import annotations

import sys
from contextlib import contextmanager

import paramiko

from ...domain.errors import SshError
from ...domain.models import SshTarget


class _ParamikoSession:
    """An open SSH session bound to a connected paramiko client.

    Yielded by `ParamikoSshClient.session`; lifetime is managed by that context
    manager. Exposes synchronous command execution and an interactive shell.
    """

    def __init__(self, client: paramiko.SSHClient) -> None:
        self._client = client

    def exec(self, command: str) -> tuple[int, str, str]:
        """Run a single command to completion and capture its output.

        Args:
            command: The remote shell command line to execute.

        Returns:
            A ``(exit_status, stdout, stderr)`` tuple; output streams are
            decoded as UTF-8 with replacement for undecodable bytes.
        """
        _stdin, stdout, stderr = self._client.exec_command(command)
        rc = stdout.channel.recv_exit_status()
        return rc, stdout.read().decode("utf-8", "replace"), stderr.read().decode("utf-8", "replace")

    def shell(self) -> int:
        """Open an interactive PTY shell and proxy it to the local terminal.

        Returns:
            The remote exit status where available, else 0.
        """
        chan = self._client.invoke_shell()
        try:
            return self._interact(chan)
        finally:
            chan.close()

    def _interact(self, chan) -> int:
        # Minimal cross-platform interactive loop. On Windows uses threads;
        # on POSIX uses select on stdin. Good enough for console CLIs.
        if sys.platform == "win32":
            return _interact_windows(chan)
        return _interact_posix(chan)


class ParamikoSshClient:
    """`SshClient` port implemented with paramiko.

    Holds the authentication preferences (key file and/or password) and opens
    short-lived sessions to a given `SshTarget`. SSH-agent keys and the user's
    default key files are also tried when permitted.
    """

    def __init__(
        self, key_filename: str | None = None, password: str | None = None, connect_timeout: float = 15.0
    ) -> None:
        self.key_filename = key_filename
        self.password = password
        self.connect_timeout = connect_timeout

    @contextmanager
    def session(self, target: SshTarget):
        """Connect to `target` and yield a session, closing it on exit.

        Args:
            target: Host, port, and username to connect to (typically the local
                end of the established Teleport tunnel).

        Yields:
            A `_ParamikoSession` for the lifetime of the context.

        Raises:
            SshError: The connection or authentication failed.
        """
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=target.host,
                port=target.port,
                username=target.username,
                key_filename=self.key_filename,
                password=self.password,
                timeout=self.connect_timeout,
                allow_agent=True,
                look_for_keys=True,
            )
        except Exception as e:
            raise SshError(f"SSH connect to {target.username}@{target.host}:{target.port} failed: {e}") from e
        try:
            yield _ParamikoSession(client)
        finally:
            client.close()


def _interact_posix(chan) -> int:
    # POSIX path: put the local TTY in raw mode so keystrokes (and control
    # characters like Ctrl-C) pass through unbuffered, then multiplex the
    # channel and stdin with select until either side closes.
    import select
    import termios
    import tty

    old = termios.tcgetattr(sys.stdin)
    try:
        tty.setraw(sys.stdin.fileno())
        chan.settimeout(0.0)
        while True:
            r, _, _ = select.select([chan, sys.stdin], [], [])
            if chan in r:
                try:
                    data = chan.recv(4096)
                    if not data:
                        break
                    sys.stdout.buffer.write(data)
                    sys.stdout.flush()
                except Exception:
                    break
            if sys.stdin in r:
                x = sys.stdin.buffer.read1(4096)
                if not x:
                    break
                chan.sendall(x)
    finally:
        termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old)
    return chan.recv_exit_status() if chan.exit_status_ready() else 0


def _interact_windows(chan) -> int:
    # Windows path: there is no select() on console handles, so run a writer
    # thread (channel -> stdout) and a reader thread (stdin -> channel) and let
    # the main thread poll a short timeout so Ctrl-C stays deliverable.
    import threading

    done = threading.Event()

    def writer():
        while True:
            try:
                data = chan.recv(4096)
            except Exception:
                break
            if not data:
                break
            sys.stdout.buffer.write(data)
            sys.stdout.flush()
        done.set()  # remote closed -> unblock the main thread immediately

    def reader():
        while not done.is_set():
            line = sys.stdin.readline()
            if not line:
                break
            try:
                chan.sendall(line)
            except Exception:
                break

    threading.Thread(target=writer, daemon=True).start()
    threading.Thread(target=reader, daemon=True).start()  # daemon: dies with process
    try:
        while not done.wait(0.2):  # poll so Ctrl-C is deliverable on Windows
            pass
    except KeyboardInterrupt:
        pass
    return 0
