"""Monitoring pipeline: data collection → analysis and correlation → risk scoring →
response → reports and charts. A failure of any source does not stop the pipeline."""

from __future__ import annotations

import json
import logging
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, TypeVar

from . import APP_NAME, __version__
from .analysis import AnalysisResult, analyze_events
from .charts import draw_all
from .colors import progress_bar
from .config import Settings
from .correlation import build_threats, rank_threats
from .models import LEVEL, LEVELS, Threat
from .notify import TelegramNotifier
from .report import save_csv, save_html, save_json
from .response import POLICY, Blocklist, Responder
from .risk import RiskModel
from .sources import IpReputation, LogLoadResult, VirusTotalClient, VulnersClient, VulnInfo, load_eve_log
from .utils import display_path, is_public_ip, iso, normalize_cve, utc_now

logger = logging.getLogger(__name__)
T = TypeVar("T")

SOURCE_STATUS = {
    "ok": "ok",
    "partial": "partial",
    "disabled": "disabled",
    "unavailable": "unavailable",
    "missing": "file not found",
    "empty": "file empty",
    "corrupted": "file corrupted",
    "error": "error",
}


@dataclass
class RunResult:
    generated_at: str
    log: LogLoadResult
    analysis: AnalysisResult
    vt_results: Dict[str, IpReputation]
    cve_info: Dict[str, VulnInfo]
    audit: Dict[str, List[VulnInfo]]
    threats: List[Threat]
    response_stats: Dict[str, int]
    sources: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    vulnerabilities: List[Dict[str, Any]] = field(default_factory=list)
    report: Dict[str, Any] = field(default_factory=dict)
    files: Dict[str, Path] = field(default_factory=dict)

    @property
    def by_level(self) -> Dict[str, int]:
        return {lvl: sum(1 for t in self.threats if t.risk_level == lvl) for lvl in reversed(LEVELS)}


def collect_vulnerabilities(analysis: AnalysisResult, cve_info: Dict[str, VulnInfo],
                            audit: Dict[str, List[VulnInfo]]) -> List[Dict[str, Any]]:
    """All checked vulnerabilities (both dangerous and below threshold) — for report and CVSS chart."""
    found: Dict[str, Dict[str, Any]] = {}
    for cve, obs in analysis.cve_observations.items():
        info = cve_info.get(cve)
        found[cve] = {
            "id": cve, "cvss": info.cvss if info else None, "title": info.title if info else "",
            "observed_in_traffic": True, "alerts": obs.alerts, "hosts": list(obs.hosts),
            "software": [], "source": "Suricata + Vulners" if info else "Suricata",
        }
    labels = {item.key: item for item in analysis.software}
    for key, vulns in audit.items():
        item = labels.get(key)
        for vuln in vulns:
            ident = normalize_cve(vuln.id) or vuln.id
            entry = found.setdefault(ident, {
                "id": ident, "cvss": vuln.cvss, "title": vuln.title, "observed_in_traffic": False,
                "alerts": 0, "hosts": [], "software": [], "source": "Vulners (by software version)",
            })
            if entry["cvss"] is None or (vuln.cvss or 0) > entry["cvss"]:
                entry["cvss"] = vuln.cvss
            if item and item.label not in entry["software"]:
                entry["software"].append(item.label)
            if item and item.host and item.host not in entry["hosts"]:
                entry["hosts"].append(item.host)
    return sorted(found.values(), key=lambda v: (-(v["cvss"] or 0), v["id"]))


class ThreatMonitor:
    def __init__(
        self,
        settings: Settings,
        *,
        session: Optional[Any] = None,
        sleep: Callable[[float], None] = time.sleep,
        vt_client: Optional[VirusTotalClient] = None,
        vulners_client: Optional[VulnersClient] = None,
        notifier: Optional[TelegramNotifier] = None,
        out: Callable[[str], None] = print,
    ) -> None:
        s = settings
        self.settings = s
        self.out = out
        self.vt = vt_client or VirusTotalClient(
            s.secrets.vt_api_key, enabled=s.virustotal.enabled, min_interval=s.virustotal.min_interval,
            max_lookups=s.virustotal.max_lookups, cache_path=s.cache_dir / "virustotal_cache.json",
            cache_ttl_hours=s.virustotal.cache_ttl_hours, timeout=s.virustotal.timeout,
            max_retries=s.virustotal.max_retries, retry_backoff=s.virustotal.retry_backoff,
            rate_limit_wait=s.virustotal.rate_limit_wait, session=session, sleep=sleep,
        )
        self.vulners = vulners_client or VulnersClient(
            s.secrets.vulners_api_key, enabled=s.vulners.enabled, software_audit=s.vulners.software_audit,
            max_vulns_per_software=s.vulners.max_vulns_per_software, timeout=s.vulners.timeout,
            max_retries=s.vulners.max_retries, retry_backoff=s.vulners.retry_backoff,
            rate_limit_wait=s.vulners.rate_limit_wait, session=session, sleep=sleep,
        )
        self.notifier = notifier or TelegramNotifier(
            s.secrets.telegram_bot_token, s.secrets.telegram_chat_id, enabled=s.telegram.enabled,
            timeout=s.telegram.timeout, proxy=s.secrets.telegram_proxy,
            max_messages=s.telegram.max_messages, min_interval=s.telegram.min_interval,
            session=session, sleep=sleep,
            history_file=s.output_dir / "notification_history.json",
        )
        self.risk_model = RiskModel.from_settings(s.risk)
        self.blocklist = Blocklist(s.output_dir / "blocklist.csv")
        self.responder = Responder(blocklist=self.blocklist, notifier=self.notifier,
                                   output_dir=s.output_dir,
                                   block_hours=s.response.block_duration_hours,
                                   block_live=s.response.block_live, out=out)
        self.runs = 0
        # ----- only_new_logs: byte-offset tracking for incremental processing -----
        self.only_new_logs = s.only_new_logs
        self._offset_path = s.cache_dir / "suricata_offset.json"
        self._log_offset = self._load_offset()
        # ----- cross-run dedup: persist handled threats so a new ThreatMonitor
        #     instance does not re-process (and re-notify) already-handled threats -----
        self._handled_path = s.cache_dir / "handled_threats.json"
        self._load_handled()

    # ---------------------------------------------------------------- helpers
    def _stage(self, number: int, title: str) -> None:
        is_tty = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
        if is_tty:
            pct = int(100 * (number - 1) / 4)
            self.out(f"\r\033[K{progress_bar(pct, 100)} · {title}...", end="")
        else:
            self.out(f"\n[{number}/4] {title}")

    def _safe(self, what: str, func: Callable[[], T], default: T) -> T:
        """Runs a step; on unexpected error writes it to the log, warns on console,
        and returns default so the pipeline keeps running."""
        try:
            return func()
        except Exception as exc:  # noqa: BLE001 — no single step should crash the whole pipeline
            logger.error("Error on step «%s»: %s — step skipped", what, exc)
            logger.debug("Error details", exc_info=True)
            self.out(f"  [!] этап «{what}» пропущен из-за ошибки: {exc}")
            return default

    # ----- only_new_logs: offset persistence -----
    def _file_ino(self) -> Optional[int]:
        """Inode of the log file — used to detect rotation/replacement."""
        try:
            return self.settings.log_path.stat().st_ino
        except OSError:
            return None

    def _load_offset(self) -> int:
        """Loads the last saved byte offset from disk. Returns 0 if none saved or
        if the underlying log file was replaced/rotated (inode changed)."""
        if not self.only_new_logs:
            return 0
        try:
            data = json.loads(self._offset_path.read_text(encoding="utf-8"))
            offset = int(data.get("offset", 0))
        except (FileNotFoundError, json.JSONDecodeError, ValueError, OSError):
            return 0
        saved_ino = data.get("ino") if isinstance(data, dict) else None
        current_ino = self._file_ino()
        if current_ino is not None and saved_ino is not None and saved_ino != current_ino:
            logger.info("[Suricata] log file was replaced/rotated — resetting offset to 0")
            return 0
        return offset

    def _save_offset(self, offset: int) -> None:
        """Persists the current byte offset to disk together with the file inode."""
        if not self.only_new_logs:
            return
        try:
            self._offset_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {"offset": offset, "ino": self._file_ino()}
            self._offset_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        except OSError:
            logger.debug("Could not save log offset to %s", self._offset_path)

    # ----- cross-run dedup: handled threats persistence -----
    def _load_handled(self) -> None:
        """Loads previously handled threat keys from disk so a new
        ThreatMonitor instance does not re-process (and re-notify) threats
        already handled in an earlier run."""
        try:
            data = json.loads(self._handled_path.read_text(encoding="utf-8"))
            for k, v in data.items():
                parts = k.split("::", 1)
                if len(parts) == 2:
                    self.responder._handled[(parts[0], parts[1])] = v
        except (OSError, ValueError, TypeError):
            pass

    def _save_handled(self) -> None:
        """Persists handled threat keys to disk."""
        try:
            self._handled_path.parent.mkdir(parents=True, exist_ok=True)
            data = {"::".join(k): v for k, v in self.responder._handled.items()}
            self._handled_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        except OSError:
            logger.debug("Could not save handled threats to %s", self._handled_path)

    def reset_offset(self) -> None:
        """Reset the byte offset so the next run reads the Suricata log from the beginning."""
        self._log_offset = 0
        try:
            self._offset_path.unlink(missing_ok=True)
        except OSError:
            pass

    # ------------------------------------------------------------------ stages
    def _collect(self):
        s = self.settings
        self._stage(1, "Data collection: Suricata logs, VirusTotal, Vulners")
        # --- only_new_logs: start from saved offset, reset if file was truncated/rotated ---
        start_offset = self._log_offset
        if self.only_new_logs:
            try:
                file_size = s.log_path.stat().st_size
            except OSError:
                file_size = 0
            if file_size < start_offset:
                logger.info("[Suricata] log truncated/rotated — resetting offset to 0")
                start_offset = 0
                self._log_offset = 0
        log = load_eve_log(s.log_path, offset=start_offset)
        self._log_offset = log.new_offset
        self._save_offset(self._log_offset)
        if log.available:
            note = f" ({log.message})" if log.message else ""
            logger.info("[Suricata] %s: events — %d%s", display_path(log.path), len(log.events), note)
        else:
            logger.error("[Suricata] %s — continuing with the remaining sources", log.message)

        analysis = self._safe("log analysis", lambda: analyze_events(log.events, s.thresholds, s.date_from, s.date_to), AnalysisResult())
        if log.available:
            logger.info("[Suricata] suspicious IPs: %d, CVEs in alerts: %d, software versions in banners: %d",
                        len(analysis.suspicious), len(analysis.cve_observations), len(analysis.software))

        vt_results: Dict[str, IpReputation] = {}
        public = [a.ip for a in analysis.suspicious if is_public_ip(a.ip)]
        if public and not self.vt.disabled_reason:
            logger.info("[VirusTotal] checking external suspicious IPs: %d", len(public))
        for activity in analysis.suspicious:
            ip = activity.ip
            vt_results[ip] = self._safe(f"VirusTotal {ip}", lambda ip=ip: self.vt.check_ip(ip),
                                        IpReputation(ip, "error", message="internal error"))
        if self.vt.disabled_reason and not self.vt.lookups and public:
            logger.warning("[VirusTotal] skipped: %s", self.vt.disabled_reason)

        cve_ids = list(analysis.cve_observations)
        cve_info: Dict[str, VulnInfo] = {}
        audit: Dict[str, List[VulnInfo]] = {}
        if cve_ids:
            cve_info = self._safe("Vulners: CVE data", lambda: self.vulners.lookup_cves(cve_ids), {})
        if analysis.software:
            audit = self._safe("Vulners: software vulnerabilities", lambda: self.vulners.audit_software(analysis.software), {})
        if self.vulners.disabled_reason and (cve_ids or analysis.software) and not self.vulners.cve_requests:
            logger.warning("[Vulners] skipped: %s", self.vulners.disabled_reason)
        return log, analysis, vt_results, cve_info, audit

    def run_once(self) -> RunResult:
        s = self.settings
        self.runs += 1
        self.notifier.sent = 0  # message limit counts per single run
        log, analysis, vt_results, cve_info, audit = self._collect()

        self._stage(2, "Source analysis and correlation, risk scoring")
        threats = self._safe("correlation and risk scoring", lambda: rank_threats(
            build_threats(analysis, vt_results, cve_info, audit, s.thresholds.cvss), self.risk_model), [])
        counts = {lvl: sum(1 for t in threats if t.risk_level == lvl) for lvl in reversed(LEVELS)}
        logger.info("Threats found: %d (%s)", len(threats),
                    ", ".join(f"{LEVEL[k]}: {v}" for k, v in counts.items()))

        self._stage(3, "Responding to threats")
        if threats:
            stats = self._safe("response", lambda: self.responder.respond(threats), {})
        else:
            stats = {}
            self.out("  no threats detected — no response needed")

        # Persist handled threats so a new ThreatMonitor instance doesn't re-notify them.
        self._save_handled()

        if getattr(self.notifier, "just_disabled", False):
            self.out(f"  [!] Telegram уведомления отключены из-за сетевой ошибки: "
                     f"{getattr(self.notifier, 'disabled_reason', '')}")
            self.notifier.just_disabled = False

        self._stage(4, "Reports and charts")
        result = RunResult(
            generated_at=iso(utc_now()), log=log, analysis=analysis, vt_results=vt_results,
            cve_info=cve_info, audit=audit, threats=threats, response_stats=stats,
        )
        result.vulnerabilities = collect_vulnerabilities(analysis, cve_info, audit)
        result.sources = self._sources(result)
        result.report = self._safe("report generation", lambda: self.build_report(result), {})
        result.files = self._write_outputs(result)
        is_tty = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
        if is_tty:
            self.out(f"\r\033[K{progress_bar(100, 100)} · Analysis complete.\n")
        return result

    # ------------------------------------------------------------------ report
    def _sources(self, result: RunResult) -> Dict[str, Dict[str, Any]]:
        log = result.log
        suricata = log.summary()
        suricata["path"] = display_path(log.path)
        suricata["details"] = (f"events: {len(log.events)}, file {display_path(log.path)}"
                               + (f"; {log.message}" if log.message else "")) if log.available else log.message

        vt = self.vt.summary()
        checked = sum(1 for r in result.vt_results.values() if r.status in ("ok", "cached", "not_found"))
        skipped_private = sum(1 for r in result.vt_results.values() if r.status == "skipped_private")
        vt["checked_ips"] = checked
        vt["details"] = (f"checked IPs: {checked} (requests: {vt['requests']}, from cache: {vt['cache_hits']}); "
                         f"internal addresses not checked: {skipped_private}"
                         + (f"; {vt['message']}" if vt["message"] else ""))

        vulners = self.vulners.summary()
        with_cvss = sum(1 for v in result.vulnerabilities if v["cvss"] is not None)
        vulners["cves_with_cvss"] = with_cvss
        vulners["details"] = (f"CVEs from alerts: {len(result.analysis.cve_observations)}, with CVSS score: {with_cvss}; "
                              f"software versions checked: {len(result.audit)}"
                              + (f"; {vulners['message']}" if vulners["message"] else ""))
        telegram = self.notifier.summary()
        telegram["details"] = (f"notifications sent: {telegram['sent']}, errors: {telegram['failed']}"
                               + (f"; {telegram['message']}" if telegram["message"] else ""))
        return {"suricata": suricata, "virustotal": vt, "vulners": vulners, "telegram": telegram}

    def build_report(self, result: RunResult) -> Dict[str, Any]:
        s = self.settings
        threats = result.threats
        top = sorted((t for t in threats if t.type == "ip"), key=lambda t: (-t.events, t.indicator))[:5]
        activity = result.analysis.activity
        return {
            "tool": APP_NAME,
            "version": __version__,
            "generated_at": result.generated_at,
            "parameters": {
                "log_path": display_path(s.log_path),
                "report_format": s.report_format,
                "thresholds": asdict(s.thresholds),
            },
            "sources": result.sources,
            "summary": {
                "events": result.analysis.total_events,
                "event_types": result.analysis.event_types,
                "suspicious_ips": len(result.analysis.suspicious),
                "threats": len(threats),
                "by_level": result.by_level,
                "by_type": {kind: sum(1 for t in threats if t.type == kind) for kind in ("ip", "vulnerability")},
                "response": result.response_stats,
                "blocked_ips_active": [e["ip"] for e in self.blocklist.active()],
                "notifications_sent": self.notifier.sent,
            },
            "risk_model": self.risk_model.describe(),
            "response_policy": POLICY,
            "threats": [t.to_dict() for t in threats],
            "top_ips": [{
                "ip": t.indicator, "events": t.events, "alerts": t.alerts,
                "dns_queries": activity[t.indicator].dns_queries if t.indicator in activity else 0,
                "distinct_ports": activity[t.indicator].distinct_ports if t.indicator in activity else 0,
                "risk_score": t.risk_score, "risk_level": t.risk_level,
            } for t in top],
            "virustotal": [asdict(rep) for rep in result.vt_results.values()],
            "vulnerabilities": result.vulnerabilities,
            "software": [{
                "host": item.host, "software": item.label, "banner": item.banner,
                "vulnerabilities_found": len(result.audit[item.key]) if item.key in result.audit else None,
            } for item in result.analysis.software],
            "files": {
                "json": "threat_report.json", "csv": "threat_report.csv", "html": "threat_report.html",
                "threats_chart": "threats_chart.png", "risk_chart": "risk_levels.png",
                "blocklist": "blocklist.csv",
            },
        }

    def _write_outputs(self, result: RunResult) -> Dict[str, Path]:
        s = self.settings
        out_dir = s.output_dir
        files: Dict[str, Path] = {}
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            logger.error("Failed to create report directory %s: %s", out_dir, exc)
            return files
        # No events and no threats — remove stale charts so the menu
        # does not display graphics from a previous run.
        if not result.analysis.total_events and not result.threats:
            self._remove_stale_charts(out_dir)
            return files
        if s.report_format in ("json", "both") and result.report:
            path = self._safe("JSON report", lambda: save_json(result.report, out_dir / "threat_report.json"), None)
            if path:
                files["json"] = path
        if s.report_format in ("csv", "both"):
            path = self._safe("CSV report", lambda: save_csv(result.threats, out_dir / "threat_report.csv"), None)
            if path:
                files["csv"] = path
        scores = [v["cvss"] for v in result.vulnerabilities if v["cvss"] is not None]
        unknown = sum(1 for v in result.vulnerabilities if v["cvss"] is None)
        used = [name for name, info in (("Suricata", result.sources.get("suricata", {})),
                                        ("VirusTotal", result.sources.get("virustotal", {})),
                                        ("Vulners", result.sources.get("vulners", {})))
                if info.get("status") in ("ok", "partial")]
        subtitle = (f"{APP_NAME} · {result.generated_at.replace('T', ' ').replace('Z', ' UTC')} · "
                    f"sources: {', '.join(used) if used else 'no data'} · "
                    f"events: {result.analysis.total_events}, threats: {len(result.threats)}")
        files.update(draw_all(out_dir, result.threats, scores, unknown, s.thresholds.cvss,
                              s.risk.levels, subtitle,
                              sources=result.sources,
                              blocked=self.blocklist.active()))
        chart_names = [files[k].name for k in ("threats_chart", "risk_chart", "source_health",
                                                "blocklist", "threats_by_type") if k in files]
        if result.report:
            path = self._safe("HTML report", lambda: save_html(result.report, result.threats,
                                                               out_dir / "threat_report.html", chart_names), None)
            if path:
                files["html"] = path
        if self.blocklist.path.exists():
            files["blocklist"] = self.blocklist.path
        for key, path in files.items():
            logger.debug("File %s: %s", key, path)
        return files

    def _remove_stale_charts(self, out_dir: Path) -> None:
        """Remove old chart PNG files so the menu does not show stale graphics when there are no logs."""
        chart_names = (
            "threats_chart.png", "risk_levels.png", "source_health.png",
            "blocklist.png", "threats_by_type.png",
        )
        for name in chart_names:
            try:
                (out_dir / name).unlink(missing_ok=True)
            except OSError:
                pass

