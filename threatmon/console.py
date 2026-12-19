"""Console output: logo and summary table of threats."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Callable, List

from . import APP_NAME, __version__
from .colors import ERR, INFO, level, MUTED, OK, pad, status, WARN
from .models import LEVEL, Threat
from .pipeline import SOURCE_STATUS, RunResult
from .response import ACTION
from .utils import PROJECT_ROOT, display_path, normalize_cve

LOGO_PATH = PROJECT_ROOT / "logo.txt"
SOURCE_NAMES = {"suricata": "Suricata", "virustotal": "VirusTotal", "vulners": "Vulners", "telegram": "Telegram"}


def print_banner(out: Callable[[str], None] = print) -> None:
    """Project logo (red) — only in a real terminal, so as not to clutter redirected output."""
    if not (hasattr(sys.stdout, "isatty") and sys.stdout.isatty()):
        return
    try:
        logo = Path(LOGO_PATH).read_text(encoding="utf-8").rstrip("\n")
    except OSError:
        logo = f"{APP_NAME} v{__version__}"
    out("\033[1;31m" + logo + "\033[0m\n")


def _fit(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


def print_threats(threats: List[Threat], out: Callable[[str], None] = print, quiet: bool = False) -> None:
    """Print a threats table for a (possibly filtered) list of Threat objects.

    Reuses the same column layout as print_summary's threat section.  Handles
    the empty case with a 'No threats matching.' message.  When ``quiet`` is
    set, prints only the threat rows — no header, no decorative separators —
    so the output stays machine-friendly.
    """
    if not threats:
        if not quiet:
            out(" No threats matching.")
        return
    if not quiet:
        out(f" {'ID':<5} {'Level':<12} {'Risk':>5}  {'Type':<4} {'Indicator':<16} {'CVSS':>4} {'VT':>3} "
            f"{'Own':>4}  {'Reaction':<34} Description")
    for t in threats:
        cvss = f"{t.cvss:.1f}" if t.cvss is not None else "—"
        vt = str(t.vt_malicious) if t.vt_malicious is not None else "—"
        kind = "IP" if t.type == "ip" else ("CVE" if normalize_cve(t.indicator) == t.indicator else "software")
        out(f" {t.id:<5} {pad(level(LEVEL.get(t.risk_level, t.risk_level)), 12)} {t.risk_score:>5.1f}  {kind:<4} "
            f"{_fit(t.indicator, 16):<16} {cvss:>4} {vt:>3} {t.events:>4}  "
            f"{_fit(ACTION.get(t.action, t.action), 34):<34} {_fit(t.title, 44)}")


def print_threat_list(
    title: str,
    threats: List[Threat],
    out: Callable[[str], None] = print,
    quiet: bool = False,
) -> None:
    """Print a unified threat table with borders, matching print_summary's style.

    Used by all menu screens that show a filtered threat list (by level, by
    type, search results, incident alerts) so they share one design.
    """
    line = "=" * 100
    if not quiet:
        out("")
        out(line)
        out(f" {title} · {len(threats)} threats")
        out(line)
    print_threats(threats, out=out, quiet=quiet)
    if not quiet:
        out("")
        out(line)


def print_summary(result: RunResult, out: Callable[[str], None] = print, quiet: bool = False) -> None:
    lvl = result.by_level
    if not quiet:
        line = "=" * 100
        out("")
        out(line)
        out(f" ANALYSIS RESULTS · events: {result.analysis.total_events} · threats: {len(result.threats)} "
            f"({ERR(str(lvl['critical']))} critical, {WARN(str(lvl['high']))} high, "
            f"{WARN(str(lvl['medium']))} medium, {OK(str(lvl['low']))} low)")
        out(line)
    else:
        out(f"{result.analysis.total_events} events · {len(result.threats)} threats "
            f"(critical {lvl['critical']}, high {lvl['high']}, medium {lvl['medium']}, low {lvl['low']})")
    print_threats(result.threats, out=out, quiet=quiet)
    if not quiet:
        out("")
        statuses = []
        for key, info in result.sources.items():
            src_status = status(SOURCE_STATUS.get(str(info.get("status")), str(info.get("status"))))
            statuses.append(f"{SOURCE_NAMES.get(key, key)} — {src_status}")
        out(" Sources: " + "; ".join(statuses))
        for key, info in result.sources.items():
            if info.get("status") not in ("ok",) and info.get("message"):
                out(f"   {SOURCE_NAMES.get(key, key)}: {info['message']}")
        if result.files:
            out(" Files: " + ", ".join(display_path(p) for p in result.files.values()))
        out(" Logs: logs/threat_monitor.log (program run), logs/incidents.log (incidents)")
        out(line)
