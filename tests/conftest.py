"""Common test fixtures. Tests do not access the network or read the real config/.env."""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:  # for older pytest versions without pythonpath parameter
    sys.path.insert(0, str(PROJECT_ROOT))

from threatmon.config import Settings  # noqa: E402

SAMPLE_LOG = PROJECT_ROOT / "data" / "sample_logs" / "suricata_eve.json"
SECRET_VARS = ("VT_API_KEY", "VULNERS_API_KEY", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID", "TELEGRAM_PROXY")


@pytest.fixture(autouse=True)
def no_real_secrets(monkeypatch):
    """No test should see real keys from the developer environment."""
    for name in SECRET_VARS:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def reset_logging():
    """Removes handlers that a test may have added (via setup_logging)."""
    yield
    for name in ("", "threatmon.journal"):
        logger = logging.getLogger(name)
        for handler in list(logger.handlers):
            if getattr(handler, "_threatmon", False):
                logger.removeHandler(handler)
                handler.close()


class FakeResponse:
    def __init__(self, status: int = 200, payload: Any = None,
                 headers: Optional[Dict[str, str]] = None, text: Optional[str] = None) -> None:
        self.status_code = status
        self._payload = payload
        self.headers = headers or {}
        self.text = text if text is not None else (json.dumps(payload) if payload is not None else "")

    def json(self) -> Any:
        if self._payload is None:
            raise ValueError("response body is not JSON")
        return self._payload


class FakeSession:
    """Returns pre-defined responses in order; an exception in the queue is raised."""

    def __init__(self, *responses: Any) -> None:
        self.responses: List[Any] = list(responses)
        self.calls: List[Dict[str, Any]] = []
        self.headers: Dict[str, str] = {}

    def request(self, method: str, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append({"method": method, "url": url, **kwargs})
        item = self.responses.pop(0) if self.responses else FakeResponse(500, {"error": "no response in test"})
        if isinstance(item, BaseException):
            raise item
        return item

    def get(self, url: str, **kwargs: Any) -> FakeResponse:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> FakeResponse:
        return self.request("POST", url, **kwargs)


class FakeNotifier:
    """Telegram stub: remembers texts instead of sending."""

    def __init__(self, ok: bool = True) -> None:
        self.ok = ok
        self.messages: List[str] = []
        self.files: List[str] = []
        self.sent = 0
        self.disabled_reason = ""
        self.active = True

    def send_message(self, text: str, chat_id: Optional[str] = None, count: bool = True,
                     reply_markup: Optional[Dict[str, Any]] = None, **kwargs):
        self.messages.append(text)
        if self.ok and count:
            self.sent += 1
        return self.ok, "sent" if self.ok else "network unavailable"

    def send_photo(self, path, caption: str = "", chat_id: Optional[str] = None,
                   force: bool = False, reply_markup: Optional[Dict[str, Any]] = None):
        self.files.append(Path(path).name)
        return self.ok, "sent"

    def send_media_group(self, paths, captions: List[str] = None,
                         chat_id: Optional[str] = None, force: bool = False):
        for path in paths:
            self.files.append(Path(path).name)
        return self.ok, "sent"

    send_document = send_photo

    def summary(self) -> Dict[str, Any]:
        return {"status": "ok", "sent": self.sent, "failed": 0, "message": ""}


def event(event_type: str, src: str, dest: str, **extra: Any) -> Dict[str, Any]:
    data = {"timestamp": "2026-12-10T09:00:00.000000+0300", "event_type": event_type,
            "src_ip": src, "dest_ip": dest, "proto": "TCP"}
    data.update(extra)
    return data


def alert(src: str, dest: str = "10.0.0.5", signature: str = "ET TEST alert", severity: int = 2,
          cves: Iterable[str] = (), dest_port: int = 80) -> Dict[str, Any]:
    body: Dict[str, Any] = {"signature": signature, "severity": severity, "category": "test"}
    if cves:
        body["metadata"] = {"cve": [c.replace("-", "_") for c in cves]}
    return event("alert", src, dest, dest_port=dest_port, alert=body)


def dns_query(src: str, name: str) -> Dict[str, Any]:
    return event("dns", src, "10.0.0.2", dest_port=53, dns={"type": "query", "rrname": name, "rrtype": "A"})


def flow(src: str, dest: str, port: int) -> Dict[str, Any]:
    return event("flow", src, dest, dest_port=port, flow={"state": "closed"})


def vt_payload(malicious: int = 0, suspicious: int = 0, country: str = "NL") -> Dict[str, Any]:
    return {"data": {"attributes": {
        "last_analysis_stats": {"malicious": malicious, "suspicious": suspicious,
                                "harmless": 60, "undetected": 25},
        "reputation": -10, "country": country, "as_owner": "Example AS"}}}


@pytest.fixture
def settings(tmp_path) -> Settings:
    """Settings for tests: temporary directories, network off, no pauses."""
    s = Settings()
    s.resolve_paths(PROJECT_ROOT)
    s.log_path = SAMPLE_LOG
    s.output_dir, s.logs_dir, s.cache_dir = tmp_path / "output", tmp_path / "logs", tmp_path / "cache"
    s.virustotal.enabled = s.vulners.enabled = s.telegram.enabled = False
    s.virustotal.min_interval = 0
    return s


def write_lines(path: Path, lines: Iterable[str]) -> Path:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path
