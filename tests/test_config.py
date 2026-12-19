"""Settings: .env, config.json, CLI parameter priority, error resilience."""

import json
import os

from threatmon.config import load_dotenv, load_settings


def test_json_values_and_cli_overrides(tmp_path):
    config = tmp_path / "config.json"
    config.write_text(json.dumps({
        "_comment": "comments are skipped",
        "report_format": "csv",
        "thresholds": {"cvss": 8.5, "alerts_per_ip": 5},
        "risk": {"levels": {"critical": 80}},
        "virustotal": {"min_interval": 0},
    }), encoding="utf-8")
    s = load_settings(config, environ={}, overrides={"thresholds.cvss": 9.0, "virustotal.enabled": False})
    assert s.report_format == "csv"
    assert s.thresholds.alerts_per_ip == 5
    assert s.thresholds.cvss == 9.0                # CLI takes precedence over file
    assert s.virustotal.enabled is False


def test_secrets_never_appear_in_repr(tmp_path):
    s = load_settings(tmp_path / "nope.json", environ={"VT_API_KEY": "SECRET-KEY-123", "TELEGRAM_BOT_TOKEN": "1:2"})
    assert s.secrets.vt_api_key == "SECRET-KEY-123"
    assert "SECRET-KEY-123" not in repr(s)
