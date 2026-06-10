"""Tests for telepy.settings: CloudConfig._parse, _cloud_cache_path, Settings."""

from __future__ import annotations

import sys

from telepy.settings import (
    CloudConfig,
    IotConfig,
    Settings,
    _cloud_cache_path,
)


def _cloud_config_dict() -> dict:
    """Minimal cloudAccessConfig.json-shaped dict covering keys _parse reads."""
    return {
        "unifiCloudAccess": {
            "region": "us-east-1",
            "accountId": "123456789012",
            "iot": {
                "region": "eu-west-1",
                "host": "mqtt.example-iot.amazonaws.com",
                "credentialsProvider": "https://creds.example.com/role-alias",
                "deviceRole": "arn:aws:iam::123456789012:role/device",
            },
            "apiGatewayUI": {"url": "https://api-ui.example.com"},
            "apiGateway": {"url": "https://api.example.com"},
        }
    }


def test_parse_maps_top_level_fields():
    cfg = CloudConfig._parse(_cloud_config_dict())
    assert isinstance(cfg, CloudConfig)
    assert cfg.region == "us-east-1"
    assert cfg.api_gateway_ui == "https://api-ui.example.com"
    assert cfg.api_gateway == "https://api.example.com"


def test_parse_maps_iot_config():
    cfg = CloudConfig._parse(_cloud_config_dict())
    assert isinstance(cfg.iot, IotConfig)
    # iot.region comes from the nested iot block, not the top-level region.
    assert cfg.iot.region == "eu-west-1"
    # account_id is sourced from the parent unifiCloudAccess.accountId.
    assert cfg.iot.account_id == "123456789012"
    assert cfg.iot.mqtt_host == "mqtt.example-iot.amazonaws.com"
    assert cfg.iot.creds_provider == "https://creds.example.com/role-alias"
    assert cfg.iot.device_role == "arn:aws:iam::123456789012:role/device"


def test_parse_missing_key_raises_keyerror():
    bad = _cloud_config_dict()
    del bad["unifiCloudAccess"]["apiGateway"]
    try:
        CloudConfig._parse(bad)
    except KeyError:
        pass
    else:
        raise AssertionError("expected KeyError for missing apiGateway")


def test_cloudconfig_is_frozen():
    cfg = CloudConfig._parse(_cloud_config_dict())
    try:
        cfg.region = "mutated"  # type: ignore[misc]
    except Exception:
        pass
    else:
        raise AssertionError("CloudConfig should be frozen/immutable")


def test_cloud_cache_path_win32_branch(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    p = _cloud_cache_path()
    assert p == tmp_path / "appdata" / "telepy" / "cloud.json"


def test_cloud_cache_path_posix_branch(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    p = _cloud_cache_path()
    assert p == tmp_path / "cache" / "telepy" / "cloud.json"


def test_cloud_cache_path_basename_is_cloud_json(monkeypatch, tmp_path):
    # Regardless of platform, the file is always named cloud.json under telepy/.
    if sys.platform == "win32":
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    else:
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    p = _cloud_cache_path()
    assert p.name == "cloud.json"
    assert p.parent.name == "telepy"


def test_settings_defaults():
    s = Settings()
    assert s.ssh_username == "root"
    assert s.ssh_port == 22
    assert s.ssh_key is None
    assert s.ssh_password is None
    assert s.keepalive == 5
    assert s.timeout == 30.0
    assert s.wireguard_exe is None
    assert s.allow_binary_download is True


def test_settings_default_collections_are_independent():
    a = Settings()
    b = Settings()
    # default_factory => each instance gets its own dict, not a shared one.
    assert a.allowed_ips == {}
    a.allowed_ips["console-1"] = ("10.0.0.0/24",)
    assert b.allowed_ips == {}


def test_settings_service_json_is_path():
    from pathlib import Path

    s = Settings()
    assert isinstance(s.service_json, Path)


def test_settings_overrides_apply():
    s = Settings(ssh_username="admin", ssh_port=2222, allow_binary_download=False)
    assert s.ssh_username == "admin"
    assert s.ssh_port == 2222
    assert s.allow_binary_download is False
