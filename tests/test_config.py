"""Configuration loading and unknown-key rejection."""

from pathlib import Path

import pytest

from registry.config import ConfigError, load_settings


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def test_required_keys(tmp_path):
    path = _write(tmp_path / "config.yaml", "log_level: info\n")
    with pytest.raises(ConfigError, match="parent_zones"):
        load_settings(path, data_dir=tmp_path)


def test_unknown_key(tmp_path):
    path = _write(
        tmp_path / "config.yaml",
        """
parent_zones:
  - name: isthisyou.me
    parent_ns: [ns1.isthisyou.me]
    server: 127.0.0.1
vetted_providers:
  - id: host-a
    name: Host A
    ns: [ns1.host-a.example]
    upload_url: https://upload.host-a.example/api/v1/zones
unexpected: true
""",
    )
    with pytest.raises(ConfigError, match="unknown"):
        load_settings(path, data_dir=tmp_path)


def test_defaults(tmp_path):
    path = _write(
        tmp_path / "config.yaml",
        """
parent_zones:
  - name: isthisyou.me
    parent_ns: [ns1.isthisyou.me]
    server: 127.0.0.1
vetted_providers:
  - id: host-a
    name: Host A
    ns: [ns1.host-a.example]
    upload_url: https://upload.host-a.example/api/v1/zones
""",
    )
    settings = load_settings(path, data_dir=tmp_path)
    assert settings.pow_difficulty == 20
    assert settings.lease_days == 365
    assert settings.renew_cooldown_days == 7
    assert settings.quarantine_days == 0
    assert "www" in settings.reserved_names
