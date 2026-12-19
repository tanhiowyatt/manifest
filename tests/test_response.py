"""Response by risk level, blocklist, notification text."""

from datetime import datetime, timedelta, timezone

from conftest import FakeNotifier

from threatmon.models import Threat
from threatmon.response import Blocklist, Responder, format_alert

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)


def threat(level, indicator="45.155.205.233", kind="ip", related=()):
    score = {"critical": 90.0, "high": 60.0, "medium": 30.0, "low": 5.0}[level]
    return Threat(id="T-01", type=kind, indicator=indicator, title="test <script>",
                  risk_level=level, risk_score=score, related_ips=list(related), reasons=["reason & more"])


def make_responder(tmp_path, notifier=None):
    notifier = notifier or FakeNotifier()
    lines = []
    responder = Responder(blocklist=Blocklist(tmp_path / "blocklist.csv"), notifier=notifier,
                          output_dir=tmp_path, block_hours=24, clock=lambda: NOW, out=lines.append)
    return responder, notifier, lines


def test_critical_blocks_ip_and_notifies(tmp_path):
    responder, notifier, lines = make_responder(tmp_path)
    t = threat("critical")
    stats = responder.respond([t])
    assert t.action == "block+notify"
    assert stats["blocked"] == 1 and stats["notified"] == 1
    assert any("iptables -I INPUT -s 45.155.205.233 -j DROP" in line for line in lines)


def test_high_only_notifies(tmp_path):
    responder, notifier, _ = make_responder(tmp_path)
    t = threat("high")
    stats = responder.respond([t])
    assert t.action == "notify" and stats["blocked"] == 0 and len(notifier.files) == 1
