"""Stage 3 — response to threats by risk level.

| Level       | Reaction                                                         |
|-------------|------------------------------------------------------------------|
| critical    | IP block (simulation) + Telegram notification + log              |
| high        | Telegram notification + log                                      |
| medium      | console warning + log                                            |
| low         | log entry in the incident journal only                           |

Blocking is simulated: the firewall command is printed, not executed,
and the address is recorded in output/blocklist.csv.
"""

from __future__ import annotations

import csv
import logging
import shlex
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from .logging_setup import JOURNAL_LOGGER
from .models import LEVEL, LEVEL_EMOJI, TYPE, Threat
from .bot_text_style import SEP, esc, sev, stamp
from .graphics import (
    GraphicsCache,
    generate_ip_event,
    generate_threat_event,
    generate_vulnerability_event,
)
from .notify import TelegramNotifier
from .utils import iso, is_public_ip, is_valid_ip, parse_iso, utc_now

logger = logging.getLogger(__name__)
journal = logging.getLogger(JOURNAL_LOGGER)

LEVEL_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
POLICY = {
    "critical": "IP block (simulation) + Telegram notification + log",
    "high": "Telegram notification + log",
    "medium": "console warning + log",
    "low": "log entry in the incident journal only",
}
ACTION = {
    "block+notify": "IP block and notification",
    "notify": "Telegram notification",
    "warn": "warning, log entry",
    "log": "log entry",
    "already_handled": "already handled earlier",
}
# Well-known benign public addresses that must never be blocked
# (public DNS resolvers and similar infrastructure).
_BENIGN_PUBLIC_IPS = frozenset({"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"})


class Blocklist:
    """Blocklist in CSV: blocked (simulation mode) addresses and block duration."""

    COLUMNS = ["ip", "blocked_at", "expires_at", "risk_level", "risk_score", "threat_id", "reason"]

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.entries: Dict[str, Dict[str, str]] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            with self.path.open(newline="", encoding="utf-8-sig") as fh:
                for row in csv.DictReader(fh):
                    ip = (row.get("ip") or "").strip()
                    if is_valid_ip(ip):
                        self.entries[ip] = {key: (row.get(key) or "") for key in self.COLUMNS}
        except (OSError, csv.Error, UnicodeDecodeError) as exc:
            logger.warning("Blocklist %s corrupted (%s) — will be recreated", self.path.name, exc)
            self.entries = {}

    def reload(self) -> None:
        """Re-read blocklist from disk, discarding stale in-memory entries.

        Call this when the blocklist file may have changed externally (e.g.
        the user cleared it) so ``is_active()`` reflects the current file
        contents instead of entries cached from a previous run.
        """
        self.entries = {}
        self._load()

    def is_active(self, ip: str, now: datetime) -> bool:
        entry = self.entries.get(ip)
        if not entry:
            return False
        expires = parse_iso(entry.get("expires_at", ""))
        return expires is None or expires > now

    def add(self, ip: str, *, now: datetime, hours: float, threat: Threat) -> Dict[str, str]:
        entry = {
            "ip": ip,
            "blocked_at": iso(now),
            "expires_at": iso(now + timedelta(hours=hours)) if hours > 0 else "",
            "risk_level": threat.risk_level,
            "risk_score": f"{threat.risk_score:.1f}",
            "threat_id": threat.id,
            "reason": threat.title,
        }
        self.entries[ip] = entry
        return entry

    def active(self, now: Optional[datetime] = None) -> List[Dict[str, str]]:
        now = now or utc_now()
        return [e for ip, e in self.entries.items() if self.is_active(ip, now)]

    def save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("w", newline="", encoding="utf-8-sig") as fh:
                writer = csv.DictWriter(fh, fieldnames=self.COLUMNS)
                writer.writeheader()
                for entry in sorted(self.entries.values(), key=lambda e: e["blocked_at"]):
                    writer.writerow(entry)
        except OSError as exc:
            logger.error("Failed to save blocklist %s: %s", self.path, exc)


def firewall_command(ip: str) -> str:
    """Command that would run on real block (Linux iptables)."""
    chain = "INPUT" if is_public_ip(ip) else "FORWARD"  # internal host — network isolation
    return f"iptables -I {chain} -s {ip} -j DROP"


def format_alert(threat: Threat, actions: List[str]) -> str:
    """Single consolidated security alert in MANIFEST SOC style (HTML, escaped).

    One message per threat: the structured text below is sent together with the
    rendered security-event card image.  Replaces the previous split text alert
    + image card, so each threat produces exactly one notification.
    """
    e = esc
    level = str(threat.risk_level)
    lines = [
        "<b>MANIFEST — Security Alert</b>",
        "",
        f"{sev(level)} <b>Threat ID:</b> <code>{e(threat.id)}</code>",
        "",
        f"UTC: {stamp()}",
        "",
        SEP,
        "",
    ]
    # --- 1. Threat
    lines.append("<b>1. Threat</b>")
    if threat.type == "ip":
        lines.append(f"IP: <code>{e(threat.indicator)}</code>")
    lines.append(f"Attack: {e(threat.title)}")
    if threat.cves:
        lines.append(f"CVE: {', '.join(e(c) for c in threat.cves)}")
    lines.append(f"Risk score: {threat.risk_score:.1f} / 100")
    if threat.cvss is not None:
        lines.append(f"CVSS: {threat.cvss:.1f}")
    if threat.alerts:
        lines.append(f"Suricata alerts: {threat.alerts}")
    if threat.events:
        lines.append(f"Security events: {threat.events}")
    lines.append("")
    # --- 2. Threat intelligence
    lines.append("<b>2. Threat intelligence</b>")
    if threat.vt_malicious is not None or threat.vt_suspicious is not None:
        parts = []
        if threat.vt_malicious is not None:
            parts.append(f"{threat.vt_malicious} malicious")
        if threat.vt_suspicious is not None:
            parts.append(f"{threat.vt_suspicious} suspicious")
        lines.append(f"VirusTotal: {', '.join(parts)}")
    if threat.cvss is not None:
        lines.append(f"Vulners: CVSS {threat.cvss:.1f}")
    if threat.cves:
        lines.append(f"Vulnerability: {', '.join(e(c) for c in threat.cves)}")
    lines.append("")
    # --- 3. Affected hosts
    lines.append("<b>3. Affected hosts</b>")
    if threat.hosts:
        lines.append(" · ".join(e(h) for h in threat.hosts[:5]))
    else:
        lines.append("—")
    lines.append("")
    # --- 4. Detection details
    lines.append("<b>4. Detection details</b>")
    for reason in threat.reasons[:5]:
        lines.append(f"• {e(reason)}")
    lines.append("")
    # --- 5. Response status
    lines.append("<b>5. Response status</b>")
    status_lines = list(actions) if actions else list(threat.action_details)
    if status_lines:
        lines.append(f"Action: {e('; '.join(status_lines))}")
    else:
        lines.append(f"Action: {e(threat.action or '—')}")
    return "\n".join(lines)


class Responder:
    def __init__(self, *, blocklist: Blocklist, notifier: TelegramNotifier,
                 output_dir: Optional[Path] = None,
                 block_hours: float = 24.0, block_live: bool = False,
                 clock: Callable[[], datetime] = utc_now,
                 out: Callable[[str], None] = print) -> None:
        self.blocklist = blocklist
        self.notifier = notifier
        self.output_dir = Path(output_dir) if output_dir is not None else None
        self.block_hours = float(block_hours)
        self.block_live = block_live
        self.clock = clock
        self.out = out
        self._handled: Dict[Tuple[str, str], str] = {}

    def _say(self, text: str) -> None:
        try:
            self.out(text)
        except UnicodeEncodeError:  # console without UTF-8 support
            self.out(text.encode("ascii", "replace").decode("ascii"))

    def respond(self, threats: List[Threat]) -> Dict[str, int]:
        """Responds to threats in descending risk order. Does not re-block an
    already-handled threat unless its risk level rose (important for watch mode),
    but still sends Telegram notifications for high/critical threats even when
    they were already handled in an earlier run."""
        now = self.clock()
        self.blocklist.reload()
        stats = {"blocked": 0, "notified": 0, "warned": 0, "logged": 0, "skipped": 0}
        changed_blocklist = False
        for threat in threats:
            key = (threat.type, threat.indicator)
            previous = self._handled.get(key)
            if previous is not None and LEVEL_ORDER[previous] >= LEVEL_ORDER[threat.risk_level]:
                threat.action = "already_handled"
                threat.action_details = ["threat already handled earlier, risk level did not rise"]
                # Дедупликация предотвращает повторную блокировку, но не повторное
                # уведомление: угрозы уровня high/critical всё равно шлются в Telegram,
                # даже если уже обрабатывались в предыдущем запуске (уровень мог упасть
                # с critical на high — тогда старый код пропускал их полностью).
                if threat.risk_level in ("critical", "high"):
                    self._notify(threat, stats)
                else:
                    stats["skipped"] += 1
                self._journal(threat)
                continue
            self._say(f"  [{threat.level.upper()}] {threat.id} risk {threat.risk_score:.1f} — "
                      f"{TYPE.get(threat.type, threat.type)} {threat.indicator}: {threat.title}")
            if threat.risk_level == "critical":
                was_blocked = self._block(threat, now, stats)
                changed_blocklist |= was_blocked
                threat.action = "block+notify"
                # Only send a Telegram notification when at least one IP was
                # actually blocked.  Internal / benign / already-blocked IPs are
                # skipped by _block() and should not flood Telegram with alerts.
                if was_blocked:
                    self._notify(threat, stats)
            elif threat.risk_level == "high":
                threat.action = "notify"
                self._notify(threat, stats)
            elif threat.risk_level == "medium":
                self._say("      -> [WARNING] analyst review needed; event recorded in incident journal")
                threat.action_details.append("console warning")
                stats["warned"] += 1
                threat.action = "warn"
            else:
                self._say("      -> [JOURNAL] event recorded in incident journal")
                threat.action = "log"
            threat.action_details.append("incident journal entry")
            stats["logged"] += 1
            self._journal(threat)
            self._handled[key] = threat.risk_level
        if changed_blocklist:
            self.blocklist.save()
        return stats

    def _block(self, threat: Threat, now: datetime, stats: Dict[str, int]) -> bool:
        targets = [threat.indicator] if threat.type == "ip" else list(threat.related_ips)
        changed = False
        for ip in targets:
            if not is_valid_ip(ip):
                continue
            if not is_public_ip(ip):  # Do not block internal/private addresses
                threat.action_details.append(f"{ip} internal address, not blocked")
                continue
            if ip in _BENIGN_PUBLIC_IPS:  # Do not block well-known benign public addresses
                threat.action_details.append(f"{ip} benign public address, not blocked")
                continue
            if self.blocklist.is_active(ip, now):
                threat.action_details.append(f"{ip} already in blocklist")
                self._say(f"      -> [BLOCK] {ip} already blocked earlier")
                continue
            entry = self.blocklist.add(ip, now=now, hours=self.block_hours, threat=threat)
            until = entry["expires_at"] or "indefinitely"
            cmd = firewall_command(ip)
            if self.block_live:
                try:
                    subprocess.run(shlex.split(cmd), check=True,
                                   capture_output=True, text=True, timeout=30)
                    mode = "live"
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired,
                        OSError) as exc:
                    self._say(f"      -> [BLOCK] {ip} live block failed: {exc}")
                    threat.action_details.append(f"IP {ip} live block failed: {exc}")
                    mode = "live(failed)"
            else:
                mode = "simulation"
            self._say(f"      -> [BLOCK] {cmd}  ({mode}, until {until})")
            threat.action_details.append(f"IP {ip} blocked ({mode}) until {until}")
            stats["blocked"] += 1
            changed = True
        if not targets:
            threat.action_details.append("no IP addresses to block")
        return changed

    def _notify(self, threat: Threat, stats: Dict[str, int]) -> None:
        text = format_alert(threat, list(threat.action_details))

        # Wait for the event image to render — an alert must never go out
        # without an image.  Rendering can fail transiently (lock contention,
        # temporary fs issues), so retry a few times before giving up.
        image_path = self._render_event_image(threat)
        if image_path is None:
            for _ in range(10):
                time.sleep(0.5)
                image_path = self._render_event_image(threat)
                if image_path is not None:
                    break

        if image_path is not None:
            caption = text if len(text) <= 1000 else text[:997] + "..."
            ok, info = self.notifier.send_photo(image_path, caption=caption)
            if not ok:
                # Photo delivery failed — fall back to plain text so the alert
                # still reaches Telegram even when the image cannot be sent.
                ok, info = self.notifier.send_message(text)
            # One alert = one photo message; do not send a separate text-only
            # duplicate when the caption is truncated.
        else:
            logger.critical(
                "Could not render event image for %s after retries — sending text-only alert",
                threat.id,
            )
            ok, info = self.notifier.send_message(text)
        if ok:
            stats["notified"] += 1
            self._say("      -> [TELEGRAM] notification sent")
            threat.action_details.append("notification sent to Telegram")
        else:
            self._say(f"      -> [TELEGRAM] not sent: {info}. Notification text saved to logs/threat_monitor.log")
            threat.action_details.append(f"notification to Telegram not sent: {info}")

    def _render_event_image(self, threat: Threat) -> Optional[Path]:
        """Render the security-event card for ``threat`` (PNG) or ``None``.

        Returns ``None`` when no render directory is configured or rendering
        fails — the image must never crash the response.

        Retries rendering a few times on transient failure — an alert must
        never go out without an image if rendering just needs another moment.
        """
        if self.output_dir is None:
            return None
        out_dir = Path(self.output_dir)
        category = "ip_events" if threat.type == "ip" else "vulnerability_events"
        out_path = out_dir / "events" / category / f"{threat.id}.png"
        cache = GraphicsCache(out_dir)
        data = {
            "id": threat.id, "type": threat.type, "indicator": threat.indicator,
            "title": threat.title, "risk_level": threat.risk_level,
            "risk_score": threat.risk_score, "cvss": threat.cvss, "cves": threat.cves,
            "hosts": threat.hosts, "related_ips": threat.related_ips,
            "software": threat.software,
        }
        last_error: Optional[Exception] = None
        for attempt in range(3):
            try:
                if threat.type == "ip":
                    card = generate_ip_event(data, out_path, cache=cache)
                elif threat.type == "vulnerability":
                    card = generate_vulnerability_event(data, out_path, cache=cache)
                else:
                    card = generate_threat_event(data, out_path, cache=cache)
                if card is not None:
                    return card
            except Exception as exc:  # noqa: BLE001 — an event image must never crash the response
                last_error = exc
                logger.warning("Image render attempt %d failed for %s: %s",
                             attempt + 1, threat.id, exc)
                time.sleep(0.1)
        logger.error("Failed to render event image for %s after 3 attempts: %s",
                     threat.id, last_error)
        return None

    def _journal(self, threat: Threat) -> None:
        journal.info("%s | %s | risk %.1f | %s %s | %s | reaction: %s", threat.id, threat.risk_level,
                     threat.risk_score, threat.type, threat.indicator, threat.title,
                     ACTION.get(threat.action, threat.action))
