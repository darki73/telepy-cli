"""Tests for telepy.adapters.credentials.session_store."""

from __future__ import annotations

import os
import sys

from telepy.adapters.credentials.session_store import (
    SessionData,
    SessionStore,
    default_session_path,
)


def _sample() -> SessionData:
    return SessionData(
        cookies={"UBIC_AUTH": "abc123", "csrf": "tok"},
        domain=".ui.com",
        user="alice@example.com",
    )


def test_save_then_load_roundtrips(tmp_path):
    store = SessionStore(path=tmp_path / "session.json")
    data = _sample()
    store.save(data)
    loaded = store.load()
    assert loaded == data
    assert loaded.cookies == {"UBIC_AUTH": "abc123", "csrf": "tok"}
    assert loaded.domain == ".ui.com"
    assert loaded.user == "alice@example.com"


def test_save_creates_parent_directory(tmp_path):
    target = tmp_path / "nested" / "deeper" / "session.json"
    store = SessionStore(path=target)
    store.save(_sample())
    assert target.is_file()


def test_missing_store_loads_empty(tmp_path):
    store = SessionStore(path=tmp_path / "does_not_exist.json")
    loaded = store.load()
    assert loaded.is_empty() is True
    assert loaded.cookies == {}
    # Defaults preserved when nothing is on disk.
    assert loaded.domain == ".ui.com"
    assert loaded.user == ""


def test_populated_store_not_empty(tmp_path):
    store = SessionStore(path=tmp_path / "session.json")
    store.save(_sample())
    loaded = store.load()
    assert loaded.is_empty() is False


def test_sessiondata_is_empty_semantics():
    assert SessionData().is_empty() is True
    # Non-empty cookies => not empty, regardless of user/domain.
    assert SessionData(cookies={"x": "y"}).is_empty() is False
    # Empty cookies but populated user is still considered empty.
    assert SessionData(user="bob").is_empty() is True


def test_load_partial_json_uses_defaults(tmp_path):
    path = tmp_path / "session.json"
    path.write_text('{"cookies": {"only": "this"}}', encoding="utf-8")
    store = SessionStore(path=path)
    loaded = store.load()
    assert loaded.cookies == {"only": "this"}
    assert loaded.domain == ".ui.com"
    assert loaded.user == ""


def test_clear_removes_file(tmp_path):
    path = tmp_path / "session.json"
    store = SessionStore(path=path)
    store.save(_sample())
    assert path.is_file()
    store.clear()
    assert not path.exists()
    # Loading after clear is empty again.
    assert store.load().is_empty() is True


def test_clear_missing_file_is_noop(tmp_path):
    store = SessionStore(path=tmp_path / "absent.json")
    # missing_ok=True => must not raise.
    store.clear()


def test_default_path_used_when_none(monkeypatch, tmp_path):
    if sys.platform == "win32":
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    else:
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    store = SessionStore()
    assert store.path == default_session_path()
    assert store.path == tmp_path / "telepy" / "session.json"


def test_default_session_path_branches(monkeypatch, tmp_path):
    if sys.platform == "win32":
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
        p = default_session_path()
        assert p == tmp_path / "appdata" / "telepy" / "session.json"
    else:
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
        p = default_session_path()
        assert p == tmp_path / "cfg" / "telepy" / "session.json"


def test_saved_file_has_0600_perms_on_posix(tmp_path):
    if sys.platform == "win32" or os.name != "posix":
        return  # POSIX-only file permission semantics.
    path = tmp_path / "session.json"
    store = SessionStore(path=path)
    store.save(_sample())
    assert oct(path.stat().st_mode)[-3:] == "600"
