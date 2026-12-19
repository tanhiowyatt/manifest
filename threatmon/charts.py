"""Stage 4 — PNG charts (matplotlib).

* ``threats_chart.png`` — top-5 suspicious IPs and CVSS distribution (base task);
* ``risk_levels.png`` — threat distribution by risk level and score per threat (block A).

Formatting: thin bars with rounded ends, light grid, value labels at bar ends.
Risk levels are colored by the status scale and always labeled with text, so color
is not the only way to tell them apart.

The dark SOC palette comes from :mod:`threatmon.theme` so the scanner charts and
the Telegram bot graphics share one visual identity.  All Matplotlib drawing is
serialized behind :data:`threatmon.graphics.RENDER_LOCK` because pyplot is not
thread-safe.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import matplotlib

matplotlib.use("Agg")  # draw to file, no GUI window

import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import BoxStyle, FancyBboxPatch, Patch, Rectangle  # noqa: E402

from .graphics import RENDER_LOCK, _container  # noqa: E402
from .models import LEVEL, LEVELS, Threat  # noqa: E402
from .theme import (  # noqa: E402
    ACCENT, BG, CARD, CARD_2, CRITICAL, DEGRADED, TEXT, TEXT_2, LEVEL_COLORS,
    STATUS_COLORS,
)

logger = logging.getLogger(__name__)

DPI = 150
BAR_PX = 40          # bar thickness in pixels in the final image
MAX_SLOT_SHARE = 0.55  # but no more than this share of space allotted to a single bar
RADIUS_PX = 6        # rounded bar end
GRID = "#2A3F4F"          # grid lines, just lighter than the card background
AXIS = CARD_2             # baseline

CVSS_BANDS = (
    ("Low\n0.1–3.9", 0.0, 4.0),
    ("Medium\n4.0–6.9", 4.0, 7.0),
    ("High\n7.0–8.9", 7.0, 9.0),
    ("Critical\n9.0–10", 9.0, 10.01),
)

plt.rcParams.update({
    "font.family": "DejaVu Sans",   # available in every matplotlib installation and supports Cyrillic
    "font.size": 9.5,
    "axes.titlesize": 11,
    "axes.titleweight": "bold",
    "axes.titlecolor": TEXT,
    "axes.titlelocation": "left",
    "axes.titlepad": 12,
})


class _BarPainter:
    """Draws bars with rounded data ends and a straight angle at the baseline.

    Pixel sizes are converted to data units after final layout,
    so rounding and thickness are identical on all charts.
    """

    def __init__(self, ax) -> None:
        ax.figure.canvas.draw()
        box = ax.get_window_extent()
        x0, x1 = ax.get_xlim()
        y0, y1 = ax.get_ylim()
        self.ax = ax
        self.px_x = abs(x1 - x0) / box.width
        self.px_y = abs(y1 - y0) / box.height

    def _rounded(self, x: float, y: float, w: float, h: float, color: str, rx: float, ry: float) -> None:
        self.ax.add_patch(FancyBboxPatch(
            (x, y), w, h, boxstyle=BoxStyle.Round(pad=0, rounding_size=rx),
            mutation_aspect=ry / rx, facecolor=color, edgecolor="none", linewidth=0, zorder=2))

    def hbar(self, y: float, length: float, color: str) -> None:
        thickness = min(BAR_PX * self.px_y, MAX_SLOT_SHARE)  # a gap always remains between bars
        rx, ry = RADIUS_PX * self.px_x, RADIUS_PX * self.px_y
        bottom = y - thickness / 2
        if length <= 0:
            return
        if length > 2 * rx:
            self._rounded(0, bottom, length, thickness, color, rx, ry)
            length -= rx  # a straight rectangle closes the rounding at the baseline
        self.ax.add_patch(Rectangle((0, bottom), length, thickness, facecolor=color,
                                    edgecolor="none", linewidth=0, zorder=2))

    def vbar(self, x: float, height: float, color: str) -> None:
        thickness = min(BAR_PX * self.px_x, MAX_SLOT_SHARE)
        rx, ry = RADIUS_PX * self.px_x, RADIUS_PX * self.px_y
        left = x - thickness / 2
        if height <= 0:
            return
        if height > 2 * ry:
            self._rounded(left, 0, thickness, height, color, rx, ry)
            height -= ry
        self.ax.add_patch(Rectangle((left, 0), thickness, height, facecolor=color,
                                    edgecolor="none", linewidth=0, zorder=2))


def _style(ax, grid_axis: str) -> None:
    ax.set_facecolor(CARD)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    baseline = "left" if grid_axis == "x" else "bottom"
    other = "bottom" if grid_axis == "x" else "left"
    ax.spines[baseline].set_color(AXIS)
    ax.spines[baseline].set_linewidth(1)
    ax.spines[other].set_visible(False)
    ax.tick_params(colors=TEXT_2, labelsize=9, length=0, pad=6)
    ax.grid(axis=grid_axis, color=GRID, linewidth=1, linestyle="-")
    ax.set_axisbelow(True)


def _empty(ax, title: str, text: str) -> None:
    ax.set_title(title, color=TEXT)
    ax.set_xticks([])
    ax.set_yticks([])
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.text(0.5, 0.5, text, ha="center", va="center", transform=ax.transAxes,
            color=TEXT_2, fontsize=11)


def _header(fig, title: str, subtitle: str) -> None:
    fig.text(0.025, 0.95, title, fontsize=14, fontweight="bold", color=TEXT, va="top")
    fig.text(0.025, 0.885, subtitle, fontsize=9.5, color=TEXT_2, va="top")


def _nice_max(value: float) -> float:
    """Upper axis bound with headroom for the value label."""
    if value <= 0:
        return 1.0
    return value * 1.18


def _integer_ticks(ax, axis: str, upper: float) -> None:
    from matplotlib.ticker import MaxNLocator
    locator = MaxNLocator(integer=True, nbins=5, min_n_ticks=2)
    (ax.xaxis if axis == "x" else ax.yaxis).set_major_locator(locator)


def _top_ips_panel(ax, threats: Sequence[Threat]) -> None:
    title = "Top-5 suspicious IPs by event count"
    ips = sorted((t for t in threats if t.type == "ip"), key=lambda t: (-t.events, t.indicator))[:5]
    if not ips:
        _empty(ax, title, "No suspicious IPs found")
        return
    _style(ax, "x")
    ax.set_title(title, color=TEXT)
    upper = _nice_max(max(t.events for t in ips))
    ax.set_xlim(0, upper)
    ax.set_ylim(len(ips) - 0.5, -0.5)  # first one on top
    ax.set_yticks(range(len(ips)))
    ax.set_yticklabels([f"{t.indicator}\n{t.level} risk" for t in ips], color=TEXT, linespacing=1.4)
    _integer_ticks(ax, "x", upper)
    ax.set_xlabel("Events in Suricata logs", color=TEXT_2, labelpad=8)
    painter = _BarPainter(ax)
    for row, threat in enumerate(ips):
        painter.hbar(row, threat.events, LEVEL_COLORS.get(threat.risk_level, ACCENT))
        ax.text(threat.events + 8 * painter.px_x, row, str(threat.events), va="center", ha="left",
                color=TEXT, fontsize=9.5)
    levels = [lvl for lvl in reversed(LEVELS) if any(t.risk_level == lvl for t in ips)]
    ax.legend(handles=[Patch(facecolor=LEVEL_COLORS[lvl], label=LEVEL[lvl]) for lvl in levels],
              title="Risk level", loc="lower right", frameon=False, fontsize=8.5,
              title_fontsize=8.5, labelcolor=TEXT_2, handlelength=1.0, handleheight=1.0)


def _cvss_panel(ax, scores: Sequence[float], unknown: int, threshold: float) -> None:
    title = "CVSS distribution of found vulnerabilities"
    if not scores:
        note = "No CVSS data"
        if unknown:
            note += f"\n(for {unknown} CVE the score is unknown — Vulners unavailable)"
        _empty(ax, title, note)
        return
    counts = [sum(1 for s in scores if low <= s < high) for _, low, high in CVSS_BANDS]
    _style(ax, "y")
    ax.set_title(title, color=TEXT)
    upper = _nice_max(max(counts))
    ax.set_xlim(-0.6, len(CVSS_BANDS) - 0.4)
    ax.set_ylim(0, upper)
    ax.set_xticks(range(len(CVSS_BANDS)))
    ax.set_xticklabels([name for name, _, _ in CVSS_BANDS], color=TEXT, linespacing=1.4)
    _integer_ticks(ax, "y", upper)
    ax.set_ylabel("Vulnerabilities", color=TEXT_2, labelpad=8)
    painter = _BarPainter(ax)
    for col, count in enumerate(counts):
        painter.vbar(col, count, ACCENT)
        ax.text(col, count + 6 * painter.px_y, str(count), ha="center", va="bottom",
                color=TEXT if count else TEXT_2, fontsize=9.5)
    note = f"Dangerous vulnerability threshold: CVSS ≥ {threshold:g}. Total with score: {len(scores)}"
    if unknown:
        note += f", no score: {unknown}"
    ax.text(0, -0.30, note, transform=ax.transAxes, color=TEXT_2, fontsize=8.5, va="top")


def _risk_levels_panel(ax, threats: Sequence[Threat], levels: Dict[str, float]) -> None:
    title = "Threats by risk level"
    if not threats:
        _empty(ax, title, "No threats detected")
        return
    counts = [sum(1 for t in threats if t.risk_level == lvl) for lvl in LEVELS]
    _style(ax, "y")
    ax.set_title(title, color=TEXT)
    upper = _nice_max(max(counts))
    ax.set_xlim(-0.6, len(LEVELS) - 0.4)
    ax.set_ylim(0, upper)
    ranges = {
        "low": f"< {levels['medium']:g}",
        "medium": f"{levels['medium']:g}–{levels['high']:g}",
        "high": f"{levels['high']:g}–{levels['critical']:g}",
        "critical": f"≥ {levels['critical']:g}",
    }
    ax.set_xticks(range(len(LEVELS)))
    ax.set_xticklabels([f"{LEVEL[lvl]}\nrisk {ranges[lvl]}" for lvl in LEVELS], color=TEXT,
                       linespacing=1.4)
    _integer_ticks(ax, "y", upper)
    ax.set_ylabel("Number of threats", color=TEXT_2, labelpad=8)
    painter = _BarPainter(ax)
    for col, (lvl, count) in enumerate(zip(LEVELS, counts)):
        painter.vbar(col, count, LEVEL_COLORS[lvl])
        ax.text(col, count + 6 * painter.px_y, str(count), ha="center", va="bottom",
                color=TEXT if count else TEXT_2, fontsize=9.5)


def _risk_scores_panel(ax, threats: Sequence[Threat], levels: Dict[str, float]) -> None:
    title = "Risk score per threat (0–100)"
    shown = list(threats[:10])
    if not shown:
        _empty(ax, title, "No threats detected")
        return
    _style(ax, "x")
    ax.set_title(title, pad=30, color=TEXT)  # threshold line labels above the axis
    ax.set_xlim(0, 100)
    ax.set_ylim(len(shown) - 0.5, -0.5)
    ax.set_yticks(range(len(shown)))
    ax.set_yticklabels([f"{t.id}  {t.indicator}" for t in shown], color=TEXT)
    ax.set_xticks([0, 20, 40, 60, 80, 100])
    ax.set_xlabel("Risk score", color=TEXT_2, labelpad=8)
    painter = _BarPainter(ax)
    for name in ("medium", "high", "critical"):
        x = levels[name]
        ax.axvline(x, color=TEXT_2, linewidth=1.5, linestyle=(0, (6, 4)), zorder=3)
        ax.text(x, -0.5 - 6 * painter.px_y, f"{LEVEL[name]} ≥ {x:g}", ha="center", va="bottom",
                color=TEXT_2, fontsize=8.5)
    for row, threat in enumerate(shown):
        painter.hbar(row, threat.risk_score, LEVEL_COLORS.get(threat.risk_level, ACCENT))
        # white backing breaks the threshold dash so the number reads clearly
        ax.text(threat.risk_score + 8 * painter.px_x, row, f"{threat.risk_score:.1f}", va="center",
                ha="left", color=TEXT, fontsize=9, zorder=4,
                bbox={"facecolor": BG, "edgecolor": "none", "pad": 1.5})
    present = [lvl for lvl in reversed(LEVELS) if any(t.risk_level == lvl for t in shown)]
    ax.legend(handles=[Patch(facecolor=LEVEL_COLORS[lvl], label=LEVEL[lvl]) for lvl in present],
              loc="lower right", frameon=True, facecolor=CARD, edgecolor="none", framealpha=0.9,
              fontsize=8.5, labelcolor=TEXT_2, handlelength=1.0, handleheight=1.0)
    if len(threats) > len(shown):
        ax.text(0, -0.2, f"Showing 10 threats with the highest risk out of {len(threats)}",
                transform=ax.transAxes, color=TEXT_2, fontsize=8.5, va="top")


def _save(fig, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=DPI, facecolor=BG)
    plt.close(fig)
    logger.info("Chart saved: %s", path)
    return path


def _render_locked(render: Callable[[], None]) -> None:
    """Run a Matplotlib rendering step under the shared render lock."""
    with RENDER_LOCK:
        render()


def plot_threats_chart(path: Path, threats: Sequence[Threat], cvss_scores: Sequence[float],
                       cvss_unknown: int, cvss_threshold: float, subtitle: str) -> Path:
    """Base chart: top-5 IPs and CVSS distribution."""

    def render() -> None:
        fig = plt.figure(figsize=(12.8, 5.6), dpi=DPI, facecolor=BG)
        _container(fig)
        _header(fig, "Threat analysis results", subtitle)
        left = fig.add_axes([0.155, 0.17, 0.33, 0.60])
        right = fig.add_axes([0.62, 0.17, 0.355, 0.60])
        _top_ips_panel(left, threats)
        _cvss_panel(right, cvss_scores, cvss_unknown, cvss_threshold)
        _save(fig, path)

    _render_locked(render)
    return path


def plot_risk_levels(path: Path, threats: Sequence[Threat], levels: Dict[str, float],
                     subtitle: str) -> Path:
    """Block A chart: distribution by risk level and score per threat."""

    def render() -> None:
        fig = plt.figure(figsize=(12.8, 5.6), dpi=DPI, facecolor=BG)
        _container(fig)
        _header(fig, "Risk levels of detected threats", subtitle)
        left = fig.add_axes([0.07, 0.17, 0.33, 0.60])
        # right panel lower by the height of threshold labels, so panel headers align on one line
        right = fig.add_axes([0.62, 0.17, 0.355, 0.555])
        _risk_levels_panel(left, threats, levels)
        _risk_scores_panel(right, threats, levels)
        _save(fig, path)

    _render_locked(render)
    return path


def plot_threats_by_type(path: Path, threats: Sequence[Threat], subtitle: str) -> Path:
    """Threat distribution by type: suspicious IP vs vulnerability."""

    def render() -> None:
        fig = plt.figure(figsize=(12.8, 5.6), dpi=DPI, facecolor=BG)
        _container(fig)
        _header(fig, "Threats by type", subtitle)
        left = fig.add_axes([0.155, 0.17, 0.33, 0.60])
        right = fig.add_axes([0.62, 0.17, 0.355, 0.60])

        ip_count = sum(1 for t in threats if t.type == "ip")
        vuln_count = sum(1 for t in threats if t.type == "vulnerability")
        total = ip_count + vuln_count

        if total > 0:
            left.pie(
                [ip_count, vuln_count],
                labels=["Suspicious IPs", "Vulnerabilities"],
                colors=[ACCENT, TEXT_2],
                startangle=90, counterclock=False,
                wedgeprops=dict(width=0.42, edgecolor=BG),
                labeldistance=1.18, pctdistance=0.78,
                autopct=lambda p: str(int(round(p * total / 100.0))),
                textprops=dict(color="white", fontsize=9),
            )
        left.set_aspect("equal")
        left.set_facecolor(CARD)
        left.set_title("Type distribution", color=TEXT)

        names = ["Suspicious IPs", "Vulnerabilities"]
        vals = [ip_count, vuln_count]
        bar_colors = [ACCENT, TEXT_2]

        _style(right, "x")
        right.set_title("Count by type", color=TEXT)
        right.barh(names, vals, color=bar_colors, height=0.55)
        xmax = max(vals) * 1.4 if max(vals) > 0 else 1
        right.set_xlim(0, xmax)
        right.set_xticks([])
        right.set_yticks(range(len(names)))
        right.set_yticklabels(names, color=TEXT, fontsize=9)
        for i, v in enumerate(vals):
            right.text(v + xmax * 0.02, i, str(v), va="center", ha="left",
                       color=TEXT, fontsize=9)

        _save(fig, path)

    _render_locked(render)
    return path


def plot_source_health(path: Path, sources: Dict[str, Dict[str, Any]], subtitle: str) -> Path:
    """Data-source health: status donut + per-source status bar."""

    SOURCE_NAMES = {
        "suricata": "Suricata",
        "virustotal": "VirusTotal",
        "vulners": "Vulners",
        "telegram": "Telegram",
    }

    def render() -> None:
        fig = plt.figure(figsize=(12.8, 5.6), dpi=DPI, facecolor=BG)
        _container(fig)
        _header(fig, "Data-source health", subtitle)
        left = fig.add_axes([0.155, 0.17, 0.33, 0.60])
        right = fig.add_axes([0.62, 0.17, 0.355, 0.60])

        # Donut: status distribution
        ok = sum(1 for s in sources.values() if s.get("status") == "ok")
        partial = sum(1 for s in sources.values() if s.get("status") == "partial")
        offline = len(sources) - ok - partial
        sizes = [ok, partial, offline]
        labels = ["Operational", "Partial", "Offline"]
        colors = [ACCENT, DEGRADED, CRITICAL]

        if sum(sizes) > 0:
            left.pie(
                sizes,
                labels=labels,
                colors=colors,
                startangle=90, counterclock=False,
                wedgeprops=dict(width=0.42, edgecolor=BG),
                labeldistance=1.18, pctdistance=0.78,
                autopct=lambda p: str(int(round(p * sum(sizes) / 100.0))),
                textprops=dict(color="white", fontsize=9),
            )
        left.set_aspect("equal")
        left.set_facecolor(CARD)
        left.set_title("Source status", color=TEXT)

        # Bar: per-source status
        names = [SOURCE_NAMES.get(k, k) for k in sources.keys()] or ["—"]
        vals = []
        bar_colors = []
        for s in sources.values():
            st = s.get("status", "n/a")
            if st == "ok":
                vals.append(1.0)
                bar_colors.append(ACCENT)
            elif st == "partial":
                vals.append(0.5)
                bar_colors.append(DEGRADED)
            else:
                vals.append(0.0)
                bar_colors.append(CRITICAL)

        _style(right, "x")
        right.set_title("Per-source status", color=TEXT)
        right.barh(names, vals, color=bar_colors, height=0.55)
        right.set_xlim(0, 1.15)
        right.set_xticks([])
        right.set_yticks(range(len(names)))
        right.set_yticklabels(names, color=TEXT, fontsize=9)

        _save(fig, path)

    _render_locked(render)
    return path


def plot_blocklist(path: Path, blocked: List[Dict[str, Any]], subtitle: str) -> Path:
    """Blocked IPs: risk-score donut + top blocked by risk score."""

    def render() -> None:
        fig = plt.figure(figsize=(12.8, 5.6), dpi=DPI, facecolor=BG)
        _container(fig)
        _header(fig, "Blocked IPs (simulation)", subtitle)
        left = fig.add_axes([0.155, 0.17, 0.33, 0.60])
        right = fig.add_axes([0.62, 0.17, 0.355, 0.60])

        if not blocked:
            _empty(left, "Risk score of blocked IPs", "No blocked IPs")
            _empty(right, "Top blocked IPs by risk", "No blocked IPs")
            _save(fig, path)
            return

        high = sum(1 for b in blocked if float(b.get("risk_score", 0) or 0) >= 7)
        medium = sum(1 for b in blocked if 4 <= float(b.get("risk_score", 0) or 0) < 7)
        low = len(blocked) - high - medium
        sizes = [high, medium, low]
        labels = ["High risk", "Medium risk", "Low risk"]
        colors = [LEVEL_COLORS["critical"], LEVEL_COLORS["high"], LEVEL_COLORS["medium"]]

        left.pie(
            sizes,
            labels=labels,
            colors=colors,
            startangle=90, counterclock=False,
            wedgeprops=dict(width=0.42, edgecolor=BG),
            labeldistance=1.18, pctdistance=0.78,
            autopct=lambda p: str(int(round(p * len(blocked) / 100.0))),
            textprops=dict(color="white", fontsize=9),
        )
        left.set_aspect("equal")
        left.set_facecolor(CARD)
        left.set_title("Blocked by risk", color=TEXT)

        top = sorted(blocked, key=lambda b: float(b.get("risk_score", 0) or 0), reverse=True)[:6]
        names = [b.get("ip", "—") for b in top]
        vals = [float(b.get("risk_score", 0) or 0) for b in top]
        bar_colors = [LEVEL_COLORS.get(b.get("risk_level", "medium"), ACCENT) for b in top]

        _style(right, "x")
        right.set_title("Top blocked by risk score", color=TEXT)
        right.barh(names, vals, color=bar_colors, height=0.55)
        xmax = max(vals) * 1.18 if max(vals) > 0 else 10
        right.set_xlim(0, xmax)
        right.set_xticks([0, 2, 4, 6, 8, 10])
        right.set_yticks(range(len(names)))
        right.set_yticklabels(names, color=TEXT, fontsize=9)
        for i, v in enumerate(vals):
            right.text(v + xmax * 0.02, i, f"{v:.1f}", va="center", ha="left",
                       color=TEXT, fontsize=9)

        _save(fig, path)

    _render_locked(render)
    return path


def draw_all(output_dir: Path, threats: List[Threat], cvss_scores: List[float], cvss_unknown: int,
             cvss_threshold: float, levels: Dict[str, float], subtitle: str,
             sources: Optional[Dict[str, Dict[str, Any]]] = None,
             blocked: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Path]:
    """Builds all charts. Failure of one chart doesn't block the others and the report."""
    files: Dict[str, Path] = {}
    jobs: List[Tuple[str, str, Callable[[Path], Path]]] = [
        ("threats_chart", "threats_chart.png",
         lambda p: plot_threats_chart(p, threats, cvss_scores, cvss_unknown, cvss_threshold, subtitle)),
        ("risk_chart", "risk_levels.png",
         lambda p: plot_risk_levels(p, threats, levels, subtitle)),
    ]
    if sources is not None:
        jobs.append(("source_health", "source_health.png",
                     lambda p: plot_source_health(p, sources, subtitle)))
    if blocked is not None:
        jobs.append(("blocklist", "blocklist.png",
                     lambda p: plot_blocklist(p, blocked, subtitle)))
    jobs.append(("threats_by_type", "threats_by_type.png",
                 lambda p: plot_threats_by_type(p, threats, subtitle)))
    for key, name, job in jobs:
        try:
            files[key] = job(Path(output_dir) / name)
        except Exception:  # noqa: BLE001 — chart must not crash the program
            logger.exception("Failed to build chart %s", name)
            plt.close("all")
    return files


__all__ = ["plot_threats_chart", "plot_risk_levels", "plot_threats_by_type",
           "plot_source_health", "plot_blocklist", "draw_all", "LEVEL_COLORS", "CVSS_BANDS"]
