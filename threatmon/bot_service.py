"""Shared data layer for the Telegram bot SOC interface.

Reads from the same artefacts the pipeline already produces
(``threat_report.json``, ``blocklist.csv``, ``notification_state.json``) so that
statistics are never duplicated or faked across handlers.  Every method returns
plain dicts/lists and degrades gracefully when a source file is missing.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .models import LEVELS
from .response import Blocklist
from .utils import parse_iso, utc_now

# Emoji used for source status cards.
STATUS_EMOJI = {
    "ok": "🟢",
    "partial": "🟠",
    "disabled": "⚪",
    "unavailable": "🔴",
    "missing": "⚪",
    "empty": "⚪",
    "corrupted": "🔴",
    "error": "🔴",
}

REPORT_FILES = [
    ("json", "threat_report.json", "Full threat report (JSON)",
     "Complete threat dataset with all detected threats, IOCs and analytics"),
    ("csv", "threat_report.csv", "Threat table (CSV)",
     "Structured threat records for filtering, sorting and further analysis"),
    ("html", "threat_report.html", "HTML report",
     "Readable security overview with threat classifications"),
    ("blocklist", "blocklist.csv", "Blocked IPs list",
     "List of blocked (simulation) IP addresses"),
]


class BotService:
    """Central data source for the bot handlers (no mock data)."""

    def __init__(
        self,
        output_dir: Path,
        notifier: Optional[Any] = None,
        *,
        now: Optional[datetime] = None,
    ) -> None:
        self.output_dir = Path(output_dir)
        self.notifier = notifier
        self._now = now

    def _now_dt(self) -> datetime:
        return self._now or utc_now()

    # ------------------------------------------------------------------ threats
    def threat_stats(self) -> Dict[str, Any]:
        """Threat statistics grouped by risk level and type (from the report)."""
        report = self._load_report()
        summary = report.get("summary", {}) if report else {}
        by_level = summary.get("by_level", {})
        by_type = summary.get("by_type", {})
        threats = report.get("threats", []) if report else []
        return {
            "total": int(summary.get("threats", len(threats))),
            "by_level": {lvl: int(by_level.get(lvl, 0)) for lvl in LEVELS},
            "by_type": {kind: int(by_type.get(kind, 0)) for kind in ("ip", "vulnerability")},
            "threats": threats,
            "generated_at": report.get("generated_at") if report else None,
            "events": int(summary.get("events", 0)),
            "suspicious_ips": int(summary.get("suspicious_ips", 0)),
        }

    def threats_by_level(self, level: str) -> List[Dict[str, Any]]:
        """Threats of a single risk level, highest risk first."""
        threats = self.threat_stats()["threats"]
        return sorted(
            [t for t in threats if str(t.get("risk_level")) == level],
            key=lambda t: float(t.get("risk_score", 0) or 0),
            reverse=True,
        )

    def threats_by_type(self, kind: str) -> List[Dict[str, Any]]:
        """Threats of a single type ("ip" / "vulnerability"), highest risk first."""
        threats = self.threat_stats()["threats"]
        return sorted(
            [t for t in threats if str(t.get("type")) == kind],
            key=lambda t: float(t.get("risk_score", 0) or 0),
            reverse=True,
        )

    # ---------------------------------------------------------------- sources
    def source_statuses(self) -> List[Dict[str, Any]]:
        """Health of each data source (Suricata, VirusTotal, Vulners, Telegram)."""
        report = self._load_report()
        sources = report.get("sources", {}) if report else {}
        order = [("suricata", "Suricata"), ("virustotal", "VirusTotal"),
                 ("vulners", "Vulners"), ("telegram", "Telegram")]
        result: List[Dict[str, Any]] = []
        for key, name in order:
            info = sources.get(key, {}) or {}
            status = str(info.get("status", "n/a"))
            result.append({
                "key": key,
                "name": name,
                "status": status,
                "details": info.get("details", "") or "",
                "emoji": STATUS_EMOJI.get(status, "⚪"),
                "ok": status in ("ok", "partial"),
            })
        return result

    # ------------------------------------------------------------- blocklist
    def blocked_ips(self) -> List[Dict[str, Any]]:
        """Blocked (simulation) IPs with active / expired status."""
        now = self._now_dt()
        blocklist = Blocklist(self.output_dir / "blocklist.csv")
        entries = blocklist.active(now)
        result: List[Dict[str, Any]] = []
        for entry in entries:
            expires = parse_iso(entry.get("expires_at", ""))
            active = expires is None or expires > now
            result.append({
                "ip": entry.get("ip", ""),
                "reason": entry.get("reason", ""),
                "risk_score": entry.get("risk_score", ""),
                "threat_id": entry.get("threat_id", ""),
                "expires_at": entry.get("expires_at", ""),
                "active": active,
            })
        return result

    # ------------------------------------------------------------- reports
    def report_files(self) -> List[Dict[str, Any]]:
        """Available report files with existence, size and modified time."""
        result: List[Dict[str, Any]] = []
        for key, name, label, description in REPORT_FILES:
            path = self.output_dir / name
            exists = path.exists()
            size_kb = 0.0
            modified: Optional[str] = None
            if exists:
                try:
                    stat = path.stat()
                    size_kb = round(stat.st_size / 1024, 1)
                    modified = iso_utc(datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc))
                except OSError:
                    pass
            result.append({
                "key": key,
                "name": name,
                "label": label,
                "description": description,
                "exists": exists,
                "path": str(path),
                "size_kb": size_kb,
                "modified": modified,
            })
        return result

    # ---------------------------------------------------------- notifications
    def notification_settings(self) -> Dict[str, Any]:
        """Notification on/off flag plus per-level toggles."""
        notifier = self.notifier
        enabled = bool(getattr(notifier, "notifications_enabled", True)) if notifier else True
        levels: Dict[str, bool] = {}
        for lvl in LEVELS:
            if notifier is not None and hasattr(notifier, "get_level_enabled"):
                levels[lvl] = bool(notifier.get_level_enabled(lvl))
            else:
                levels[lvl] = True
        return {"enabled": enabled, "levels": levels}

    def set_notification_setting(self, key: str, value: bool) -> None:
        """Update a notification setting and persist it (no-op without a notifier)."""
        notifier = self.notifier
        if notifier is None:
            return
        if key == "notifications":
            if bool(value):
                if hasattr(notifier, "enable_notifications"):
                    notifier.enable_notifications()
            else:
                if hasattr(notifier, "disable_notifications"):
                    notifier.disable_notifications()
        elif key in LEVELS and hasattr(notifier, "set_level_enabled"):
            notifier.set_level_enabled(key, bool(value))

    # ------------------------------------------------------------ system health
    def system_health(self) -> Dict[str, Any]:
        """Overall system health computed from source statuses."""
        statuses = self.source_statuses()
        total = len(statuses) or 1
        operational = sum(1 for s in statuses if s["status"] == "ok")
        partial = sum(1 for s in statuses if s["status"] == "partial")
        offline = sum(1 for s in statuses if s["status"] in
                      ("disabled", "unavailable", "error", "missing", "corrupted"))
        if offline == 0 and partial == 0:
            overall = "operational"
        elif offline == 0:
            overall = "degraded"
        else:
            overall = "partial"
        return {
            "overall": overall,
            "operational": operational,
            "partial": partial,
            "offline": offline,
            "total": len(statuses),
            "pct_ok": round(100.0 * operational / len(statuses)) if statuses else 0,
            "statuses": statuses,
        }

    # ----------------------------------------------------------------- internals
    def _load_report(self) -> Optional[Dict[str, Any]]:
        path = self.output_dir / "threat_report.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None


def iso_utc(dt: datetime) -> str:
    """ISO 8601 UTC timestamp with a 'Z' suffix."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
