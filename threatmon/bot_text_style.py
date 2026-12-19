"""MANIFEST SOC text style for Telegram bot responses.

All output is HTML markup (Telegram ``parse_mode="HTML"``). The style mirrors the
MANIFEST SOC dashboard so chat and dashboard speak the same language:

* uppercase section labels with ``────────────────`` separators,
* emoji + UPPERCASE severity/status chips (never colour alone),
* ``<code>`` for identifiers, scores, IPs, CVEs and paths,
* bold for key metrics,
* ``DD Mon YYYY · HH:MM UTC`` timestamps,
* concise, active-voice copy, no filler.
"""

from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .models import LEVELS, LEVEL_EMOJI, TYPE
from .utils import parse_iso, utc_now

SEP = "────────────────"
TS_FORMAT = "%d %b %Y · %H:%M UTC"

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

LEVEL_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
}

STATUS_LABEL = {
    "ok": "ONLINE",
    "partial": "PARTIAL",
    "offline": "OFFLINE",
}

TYPE_LABEL = {
    "ip": "SUSPICIOUS IP",
    "vulnerability": "VULNERABILITY",
}


def esc(value: str) -> str:
    """Escape text for Telegram HTML parse_mode."""
    return html.escape(str(value))


def stamp(dt: Optional[datetime] = None) -> str:
    """UTC timestamp, e.g. ``15 Dec 2026 · 17:53 UTC``."""
    return (dt or utc_now()).astimezone(timezone.utc).strftime(TS_FORMAT)


def sev(level: str) -> str:
    """Severity chip: emoji + UPPERCASE level."""
    return f"{LEVEL_EMOJI.get(level, '⚪')} {LEVEL_LABEL.get(level, str(level).upper())}"


def src_status(status: str) -> str:
    """Source status chip: emoji + UPPERCASE status."""
    key = str(status).lower()
    return f"{STATUS_EMOJI.get(key, '⚪')} {STATUS_LABEL.get(key, key.upper())}"


def section(label: str) -> str:
    """A section block framed by separators."""
    return f"{SEP}\n<b>{esc(label).upper()}</b>\n{SEP}"


def metric(label: str, value: str) -> str:
    """Key metric line: ``Label: <b>value</b>``."""
    return f"<b>{esc(label)}</b>: <b>{esc(value)}</b>"


def kv(key: str, value: str) -> str:
    """Key/value line with the value in monospace."""
    return f"{esc(key)}: <code>{esc(value)}</code>"


def bullet(text: str) -> str:
    return f"• {esc(text)}"


def _score(value: Any) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def blocked_line(b: Dict[str, Any]) -> str:
    """Single blocked-IP list line."""
    ip = esc(str(b.get("ip", "")))
    score = _score(b.get("risk_score"))
    reason = esc(str(b.get("reason", "")))[:50]
    active = bool(b.get("active"))
    chip = "🟢 ACTIVE" if active else "🔴 EXPIRED"
    return f"<code>{ip}</code> · {score:.1f} · {reason} · {chip}"


def source_line(s: Dict[str, Any]) -> str:
    """Single source-health line."""
    name = esc(str(s.get("name", "")))
    status = src_status(s.get("status", "n/a"))
    details = esc(str(s.get("details", "") or "—"))
    return f"{status} {name} · {details}"


# ------------------------------------------------------------------ commands


def format_start() -> str:
    lines = [
        "<b>MANIFEST</b>",
        "",
        "Welcome to MANIFEST. A system for threat monitoring, security event analysis, and data source health monitoring.",
        "",
        "Select the desired section from the command menu.",
    ]
    return "\n".join(lines)


def format_help() -> str:
    """Command list in SOC style, matching the MANIFEST command menu."""
    lines = [
        "<b>MANIFEST — COMMAND MENU</b>",
        "",
    ]
    commands = [
        ("/dashboard", "Dashboard overview.",
         "System health, threat statistics and connected data sources."),
        ("/threats", "Threat overview.",
         "Detected threats grouped by severity and type."),
        ("/analytics", "Data-source health.",
         "Connection status, API availability and data collection diagnostics."),
        ("/reports", "Security reports.",
         "View and download generated reports."),
        ("/blocked", "Blocked IP addresses.",
         "View suspicious IPs marked as blocked (simulation mode)."),
        ("/settings", "Notification settings.",
         "Configure alert preferences and notification options."),
        ("/help", "Command reference.",
         "View available commands and usage information."),
    ]
    for i, (cmd, first, second) in enumerate(commands):
        if i:
            lines.append("")
        lines.append(cmd)
        lines.append("")
        lines.append(first)
        lines.append(second)
    return "\n".join(lines)


def format_dashboard(stats: Dict[str, Any], statuses: List[Dict[str, Any]],
                     blocked: List[Dict[str, Any]], health: Dict[str, Any],
                     now: Optional[datetime] = None) -> str:
    n_active = sum(1 for b in blocked if b.get("active"))
    lines = [
        "<b>MANIFEST — Dashboard</b>",
        f"UTC: {stamp(now)}",
        metric("Total threats", str(stats.get("total", 0))),
        metric("Security events", str(stats.get("events", 0))),
        metric("Suspicious IPs", str(stats.get("suspicious_ips", 0))),
        metric("System health", health.get("overall", "—").upper()),
        metric("Sources operational", f"{health.get('operational', 0)} / {health.get('total', 0)}"),
        "",
        section("Threats by level"),
    ]
    for i, lvl in enumerate(LEVELS):
        if i:
            lines.append("")
        lines.append(f"{sev(lvl)} {stats.get('by_level', {}).get(lvl, 0)}")
    lines.append(section("Sources"))
    for i, s in enumerate(statuses):
        if i:
            lines.append("")
        lines.append(source_line(s))
    lines.append("")
    lines.append(metric("Blocked IPs (simulation)", f"{len(blocked)} total · {n_active} active"))
    return "\n".join(lines)


def format_threats_overview(stats: Dict[str, Any]) -> str:
    lines = [
        "<b>MANIFEST — Threats Overview</b>",
        f"Generated: {stats.get('generated_at') or '—'}",
        metric("Total threats", str(stats.get("total", 0))),
        metric("Security events", str(stats.get("events", 0))),
        metric("Suspicious IPs", str(stats.get("suspicious_ips", 0))),
        "",
        section("Threats by risk level"),
    ]
    for i, lvl in enumerate(LEVELS):
        if i:
            lines.append("")
        lines.append(f"{sev(lvl)} {stats.get('by_level', {}).get(lvl, 0)}")
    lines.append(section("Threats by type"))
    for kind in ("ip", "vulnerability"):
        label = TYPE_LABEL.get(kind, kind.upper())
        lines.append(f"• {label}: {stats.get('by_type', {}).get(kind, 0)}")
    return "\n".join(lines)


def format_analytics(statuses: List[Dict[str, Any]], health: Dict[str, Any],
                     now: Optional[datetime] = None) -> str:
    lines = [
        "",
        "📡 <b>Data-source health</b>",
        "",
        f"Overall: {health.get('overall', '—').upper()} · {health.get('operational', 0)}/{health.get('total', 0)} operational",
        "",
        f"UTC: {stamp(now)}",
        "",
        f"{SEP}",
    ]
    for i, s in enumerate(statuses, 1):
        lines.append("")
        lines.append(f"<b>{i}. {esc(s.get('name', ''))}</b>")
        lines.append(kv("Status", src_status(s.get("status", "n/a"))))
        details = esc(str(s.get("details", "") or "—"))
        if details and details != "—":
            lines.append(kv("Details", details))
    return "\n".join(lines)


def format_blocked(blocked: List[Dict[str, Any]], page: int, pages: int) -> str:
    total = len(blocked)
    start = (page - 1) * 8
    chunk = blocked[start:start + 8]
    if not total:
        return "\n".join([
            "",
            "🚫 <b>BLOCKED IPs</b>",
            "",
            "Mode: SIMULATION",
            "",
            f"Total: 0 · Page: 1/{max(1, pages)}",
            "",
            f"{SEP}",
            "",
            "none",
        ])
    lines = [
        "",
        "🚫 <b>BLOCKED IPs</b>",
        "",
        "Mode: SIMULATION",
        "",
        f"Total: {total} · Page: {page}/{max(1, pages)}",
        "",
        f"{SEP}",
    ]
    for i, b in enumerate(chunk, 1):
        ip = esc(str(b.get("ip", "")))
        score = _score(b.get("risk_score"))
        active = bool(b.get("active"))
        chip = "🟢 ACTIVE" if active else "🔴 EXPIRED"
        reason = esc(str(b.get("reason", "")))
        lines.append("")
        lines.append(f"<b>{i}. {ip}</b>")
        lines.append(kv("Status", chip))
        lines.append(kv("Risk score", f"{score:.1f}"))
        if reason:
            lines.append(kv("Attack", reason))
    return "\n".join(lines)


THREATS_PER_PAGE = 8


def format_threat_card(t: Dict[str, Any], number: int) -> List[str]:
    """Single threat card lines (used by every threat tab)."""
    level = str(t.get("risk_level", "low"))
    score = _score(t.get("risk_score"))
    kind = str(t.get("type", ""))
    type_label = str(t.get("type_label", kind))
    indicator = esc(str(t.get("indicator", "")))
    cves = [esc(c) for c in (t.get("cves") or [])]
    lines = [f"<b>{number}. {sev(level)}</b>"]
    if kind == "ip":
        lines.append(kv("IP", indicator))
    elif kind == "vulnerability":
        if cves:
            lines.append(kv("CVE", ", ".join(cves)))
        elif indicator:
            lines.append(kv("CVE", indicator))
    lines.append(kv("Risk score", f"{score:.1f}"))
    lines.append(kv("Type", type_label))
    if cves and kind != "vulnerability":
        lines.append(kv("CVE", ", ".join(cves)))
    return lines


def format_threats_list(threats: List[Dict[str, Any]], title: str,
                        page: int, pages: int) -> str:
    """Threat list tab in Data-source health card style."""
    total = len(threats)
    start = (page - 1) * THREATS_PER_PAGE
    chunk = threats[start:start + THREATS_PER_PAGE]
    lines = [
        "",
        f"<b>{esc(title).upper()}</b>",
        "",
        f"Total: {total}",
        "",
        f"Page: {page}/{max(1, pages)}",
        "",
        f"{SEP}",
    ]
    for i, t in enumerate(chunk, 1):
        lines.append("")
        lines.extend(format_threat_card(t, i))
    if not total:
        lines.append("none detected")
    return "\n".join(lines)


def format_reports(files: List[Dict[str, Any]]) -> str:
    lines = [
        "📁 <b>AVAILABLE REPORTS</b>",
        "Select a report to download.",
        "",
        f"{SEP}",
    ]
    for i, f in enumerate(files, 1):
        lines.append("")
        name_raw = str(f.get("label", ""))
        if " (" in name_raw:
            name_raw = name_raw.split(" (", 1)[0]
        name = esc(name_raw.upper())
        fmt = esc(str(f.get("key", "")).upper())
        description = esc(str(f.get("description") or ""))
        modified_raw = str(f.get("modified") or "")
        if f.get("exists") and modified_raw:
            try:
                modified = parse_iso(modified_raw).strftime(TS_FORMAT)
            except (ValueError, TypeError, AttributeError):
                modified = esc(modified_raw)
        else:
            modified = "—"
        lines.append(f"{i}. {name}")
        lines.append(f"Format: {fmt}")
        if description:
            lines.append(description)
        lines.append(f"Generated: {modified}")
    if not files:
        lines.append("")
        lines.append("none")
    return "\n".join(lines)


def format_settings(settings: Dict[str, Any]) -> str:
    enabled = bool(settings.get("enabled", True))
    chip = "🟢 ENABLED" if enabled else "🔴 DISABLED"
    lines = [
        "🔔 <b>NOTIFICATION SETTINGS</b>",
        "",
        f"Notification system: {chip}",
    ]
    return "\n".join(lines)
