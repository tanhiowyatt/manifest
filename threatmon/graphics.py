"""Unified MANIFEST SOC graphics engine.

Shared by the scanner (``threatmon/charts.py``) and the Telegram bot
(``threatmon/bot_graphics.py``).  Provides:

* the SOC design tokens (see :mod:`threatmon.theme`),
* a content-hash image cache with automatic invalidation,
* a serialization lock so Matplotlib (not thread-safe) is never rendered
  concurrently,
* analytics charts rendered with Matplotlib,
* professional security event cards rendered with Pillow.

Handlers never need to know which graphics library is used internally.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import matplotlib

matplotlib.use("Agg")  # headless: draw to file, no GUI window
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

from PIL import Image, ImageDraw, ImageFont  # noqa: E402

from .theme import (
    ACCENT,
    BG,
    BLUE,
    CARD,
    CARD_2,
    CRITICAL,
    DEGRADED,
    DPI,
    FIG_H,
    FIG_W,
    FONT_MONO,
    FONT_SANS,
    HIGH,
    LEVEL_COLORS,
    LEVEL_ORDER,
    LEVEL_LABELS,
    MEDIUM,
    LOW,
    STATUS_COLORS,
    TEXT,
    TEXT_2,
    THEME_VERSION,
    BRAND,
    BRAND_SHORT,
)

logger = logging.getLogger(__name__)

# One serializer for all rendering.  Matplotlib's pyplot is not thread-safe,
# and serializing Pillow composition too keeps output deterministic under load.
RENDER_LOCK = threading.Lock()

CHART_SUBDIR = "charts"
EVENT_SUBDIR = "events"
CACHE_SUBDIR = "cache"
CACHE_FILENAME = "graphics_cache.json"

# Pillow card geometry.
CARD_W, CARD_H = 900, 600
PAD = 40

SEVERITY_COLORS = {
    "critical": CRITICAL,
    "high": HIGH,
    "medium": MEDIUM,
    "low": LOW,
}

__all__: List[str] = [
    "RENDER_LOCK", "GraphicsCache", "cached_render",
    "generate_threat_chart", "generate_source_dashboard",
    "generate_blocklist_chart", "generate_main_dashboard",
]


# ------------------------------------------------------------------- fonts
def _matplotlib_ttf_dir() -> Optional[Path]:
    """Directory shipping the DejaVu fonts bundled with Matplotlib."""
    try:  # noqa: WPS501
        from matplotlib import _get_data_path  # type: ignore[attr-defined]

        return Path(_get_data_path()) / "fonts" / "ttf"
    except Exception:  # noqa: BLE001 — fonts are optional for Matplotlib charts
        return None


def _pil_font(size: int, mono: bool = False) -> ImageFont.FreeTypeFont:
    """Load a Pillow font, falling back gracefully to the bitmap default."""
    ttf_dir = _matplotlib_ttf_dir()
    candidates: List[Path] = []
    if ttf_dir is not None:
        if mono:
            candidates += [ttf_dir / "DejaVuSansMono.ttf", ttf_dir / "DejaVuSansMono-Bold.ttf"]
        else:
            candidates += [ttf_dir / "DejaVuSans.ttf", ttf_dir / "DejaVuSans-Bold.ttf"]
    # Common system locations as a fallback.
    candidates += [
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
        Path("/System/Library/Fonts/Supplemental/Courier New.ttf"),
        Path("/System/Library/Fonts/Supplemental/Arial.ttf"),
    ]
    seen: set[str] = set()
    for path in candidates:
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        if path.exists():
            try:
                return ImageFont.truetype(key, size)
            except (OSError, ValueError):
                continue
    return ImageFont.load_default()


def _fit(text: str, font: ImageFont.FreeTypeFont, max_w: float,
         draw: ImageDraw.ImageDraw) -> str:
    """Truncate ``text`` with an ellipsis so it fits within ``max_w`` pixels."""
    text = str(text)
    if draw.textlength(text, font=font) <= max_w:
        return text
    while text and draw.textlength(text + "…", font=font) > max_w:
        text = text[:-1]
    return text + "…"


# ------------------------------------------------------------------- cache
class GraphicsCache:
    """Content-hash cache for generated images.

    A cache key is SHA-256 over ``(chart kind, theme version, input payload)``,
    so the image is regenerated exactly when the underlying data (or the theme)
    changes and reused otherwise.  Event cards use unique event identifiers so
    one event never overwrites another and historical cards are retained.
    """

    def __init__(self, output_dir: Path) -> None:
        self.output_dir = Path(output_dir)
        self.cache_path = self.output_dir / CACHE_SUBDIR / CACHE_FILENAME
        self._data: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._load()

    def _load(self) -> None:
        try:
            raw = json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            self._data = {}
            return
        self._data = {k: v for k, v in raw.items() if isinstance(v, dict)}

    def _save(self) -> None:
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(
                json.dumps(self._data, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        except OSError as exc:  # cache must never crash rendering
            logger.debug("Could not write graphics cache: %s", exc)

    @staticmethod
    def key_for(kind: str, payload: Any, theme_version: str = THEME_VERSION) -> str:
        """Deterministic cache key from chart kind, theme version and payload."""
        h = hashlib.sha256()
        h.update(kind.encode("utf-8"))
        h.update(b"\0")
        h.update(theme_version.encode("utf-8"))
        h.update(b"\0")
        h.update(json.dumps(payload, sort_keys=True, default=str).encode("utf-8"))
        return h.hexdigest()

    def get(self, key: str) -> Optional[Path]:
        with self._lock:
            entry = self._data.get(key)
        if not entry:
            return None
        path = Path(entry.get("path", ""))
        if path.exists() and path.stat().st_size > 0:
            return path
        return None

    def put(self, key: str, path: Path, kind: str = "") -> None:
        with self._lock:
            self._data[key] = {"path": str(path), "kind": kind, "ts": time.time()}
        self._save()

    def prune_missing(self) -> None:
        """Drop cache entries whose image file no longer exists."""
        with self._lock:
            stale = [k for k, v in self._data.items()
                     if not Path(v.get("path", "")).exists()]
            for k in stale:
                self._data.pop(k, None)
            self._save()


def cached_render(
    cache: GraphicsCache,
    kind: str,
    payload: Any,
    out_path: Path,
    render: Callable[[Path], None],
) -> Optional[Path]:
    """Return a cached image, or render it under the lock and cache the result.

    Double-checked locking keeps concurrent callers from rendering the same
    image twice.  A render failure returns ``None`` and never raises.
    """
    key = GraphicsCache.key_for(kind, payload)
    cached = cache.get(key)
    if cached is not None:
        logger.debug("Graphics cache hit: %s -> %s", kind, cached.name)
        return cached
    with RENDER_LOCK:
        cached = cache.get(key)
        if cached is not None:
            return cached
        try:
            render(out_path)
        except Exception:  # noqa: BLE001 — graphics must never crash the caller
            logger.exception("Graphics render failed: %s", kind)
            plt.close("all")
            return None
        if out_path.exists() and out_path.stat().st_size > 0:
            cache.put(key, out_path, kind=kind)
            return out_path
        return None


# ------------------------------------------------------------------- matplotlib helpers
def _new_fig() -> plt.Figure:
    fig = plt.figure(figsize=(FIG_W, FIG_H), dpi=DPI)
    fig.patch.set_facecolor(BG)
    return fig


def _save(fig: plt.Figure, out_path: Path) -> Optional[Path]:
    try:
        out_path = Path(out_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        fig.savefig(out_path, dpi=DPI, facecolor=BG, bbox_inches="tight")
        plt.close(fig)
        logger.debug("Chart saved: %s", out_path)
        return out_path
    except Exception:  # noqa: BLE001 — a chart failure must not crash the caller
        logger.exception("Failed to save chart %s", out_path)
        try:
            plt.close(fig)
        except Exception:
            pass
        return None


def _style_ax(ax: plt.Axes, *, title: Optional[str] = None) -> None:
    ax.set_facecolor(CARD)
    for spine in ax.spines.values():
        spine.set_visible(True)
        spine.set_color(TEXT_2)
        spine.set_linewidth(0.5)
    ax.tick_params(colors=TEXT_2, labelsize=8)
    ax.xaxis.label.set_color(TEXT)
    ax.yaxis.label.set_color(TEXT)
    if title:
        ax.set_title(title, color=TEXT, fontsize=10, pad=8, loc="left")
    ax.grid(False)


def _title(fig: plt.Figure, text: str) -> None:
    fig.text(0.04, 0.975, text, color=TEXT, fontsize=12, ha="left", va="top")


def _utc_stamp() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _container(fig: plt.Figure,
               rect: Tuple[float, float, float, float] = (0.03, 0.08, 0.94, 0.84)) -> None:
    """Add a subtle background container behind chart panels.

    Creates a distinct dark surface (CARD_2) with a thin border (TEXT_2) so
    charts never appear to float without a defined visual area.
    """
    left, bottom, width, height = rect
    patch = FancyBboxPatch(
        (left, bottom), width, height,
        transform=fig.transFigure,
        boxstyle="round,pad=0.002,rounding_size=0.008",
        facecolor=CARD_2,
        edgecolor=TEXT_2,
        linewidth=0.5,
        zorder=0,
    )
    fig.add_artist(patch)


def _pie(ax: plt.Axes, sizes: Sequence[int], labels: Sequence[str],
         colors: Sequence[str], title: str) -> None:
    total = sum(sizes)
    if total:
        wedges, texts, autotexts = ax.pie(
            sizes, labels=labels, colors=colors, startangle=90, counterclock=False,
            wedgeprops=dict(width=0.42, edgecolor=BG),
            labeldistance=1.18, pctdistance=0.78,
            autopct=lambda p: str(int(round(p * total / 100.0))),
            textprops=dict(color="white", fontsize=9),
        )
        for t in texts:
            t.set_color(TEXT)
            t.set_fontsize(10)
    else:
        ax.text(0.5, 0.5, "no data", ha="center", va="center", color=TEXT_2, fontsize=11)
    ax.set_aspect("equal")
    _style_ax(ax, title=title)


# ------------------------------------------------------------------- analytics (Matplotlib)
def generate_threat_chart(stats: Dict[str, Any], out_path: Path,
                          cache: Optional[GraphicsCache] = None) -> Optional[Path]:
    """Risk-level donut + threat-type bar + headline stats panel."""
    out_path = Path(out_path)
    cache = cache or GraphicsCache(out_path.parent.parent)
    total = int(stats.get("total", 0))
    by_level = stats.get("by_level") or {}
    by_type = stats.get("by_type") or {}
    events = int(stats.get("events", 0))
    suspicious_ips = int(stats.get("suspicious_ips", 0))
    payload = {"total": total, "by_level": by_level, "by_type": by_type,
               "events": events, "suspicious_ips": suspicious_ips}

    def render(path: Path) -> None:
        fig = _new_fig()
        _container(fig)
        gs = fig.add_gridspec(2, 2, height_ratios=[1.35, 1], hspace=0.22, wspace=0.14,
                              left=0.04, right=0.96, top=0.88, bottom=0.12)
        ax_donut = fig.add_subplot(gs[0, 0])
        ax_bar = fig.add_subplot(gs[0, 1])
        ax_panel = fig.add_subplot(gs[1, :])

        labels = [LEVEL_LABELS[lvl] for lvl in LEVEL_ORDER]
        sizes = [int(by_level.get(lvl, 0)) for lvl in LEVEL_ORDER]
        colors = [LEVEL_COLORS[lvl] for lvl in LEVEL_ORDER]
        _pie(ax_donut, sizes, labels, colors, "Threats by risk level")

        kinds = [("ip", "IP"), ("vulnerability", "Vulnerability")]
        vals = [int(by_type.get(k, 0)) for k, _ in kinds]
        names = [k[1] for k in kinds]
        ax_bar.barh(names, vals, color=[ACCENT, TEXT_2], height=0.55)
        ax_bar.invert_yaxis()
        xmax = max(vals) * 1.4 if max(vals) else 1
        ax_bar.set_xlim(0, xmax)
        ax_bar.set_yticks(range(len(names)))
        ax_bar.set_yticklabels(names, color=TEXT, fontsize=9)
        for i, v in enumerate(vals):
            ax_bar.text(v + xmax * 0.02, i, str(v), va="center", color=TEXT, fontsize=9)
        _style_ax(ax_bar, title="Threats by type")

        ax_panel.set_facecolor(CARD)
        ax_panel.axis("off")
        ax_panel.text(0.02, 0.62, f"{total}", color=TEXT, fontsize=16,
                      fontweight="bold", transform=ax_panel.transAxes)
        ax_panel.text(0.02, 0.30, "total threats", color=TEXT_2, fontsize=10,
                      transform=ax_panel.transAxes)
        ax_panel.text(0.34, 0.62, f"{events}", color=ACCENT, fontsize=12,
                      transform=ax_panel.transAxes)
        ax_panel.text(0.34, 0.30, "events", color=TEXT_2, fontsize=10,
                      transform=ax_panel.transAxes)
        ax_panel.text(0.66, 0.62, f"{suspicious_ips}", color=TEXT_2, fontsize=12,
                      transform=ax_panel.transAxes)
        ax_panel.text(0.66, 0.30, "suspicious IPs", color=TEXT_2, fontsize=10,
                      transform=ax_panel.transAxes)

        _title(fig, f"Threat overview  ·  {BRAND_SHORT} SOC  ·  {_utc_stamp()}")
        _save(fig, path)

    return cached_render(cache, "threat_chart", payload, out_path, render)


def generate_source_dashboard(statuses: Sequence[Dict[str, Any]], out_path: Path,
                              cache: Optional[GraphicsCache] = None) -> Optional[Path]:
    """Source health donut + per-source status bar + operational % panel."""
    out_path = Path(out_path)
    cache = cache or GraphicsCache(out_path.parent.parent)
    ok = sum(1 for s in statuses if s.get("status") == "ok")
    partial = sum(1 for s in statuses if s.get("status") == "partial")
    offline = sum(1 for s in statuses if s.get("status") not in ("ok", "partial"))
    total = len(statuses) or 1
    pct = round(100.0 * ok / total)
    payload = {"ok": ok, "partial": partial, "offline": offline, "statuses": statuses}

    def render(path: Path) -> None:
        fig = _new_fig()
        _container(fig)
        gs = fig.add_gridspec(2, 2, height_ratios=[1.35, 1], hspace=0.22, wspace=0.14,
                              left=0.04, right=0.96, top=0.88, bottom=0.12)
        ax_health = fig.add_subplot(gs[0, 0])
        ax_bar = fig.add_subplot(gs[0, 1])
        ax_panel = fig.add_subplot(gs[1, :])

        _pie(ax_health, [ok, partial, offline],
             ["Operational", "Degraded", "Offline"],
             [ACCENT, DEGRADED, CRITICAL], "Source health")

        names = [s.get("name", "—") for s in statuses] or ["—"]
        vals = [1.0 if s.get("ok") else (0.5 if s.get("status") == "partial" else 0.0)
                for s in statuses]
        bar_colors = [STATUS_COLORS.get(s.get("status"), TEXT_2) for s in statuses]
        ax_bar.barh(names, vals, color=bar_colors, height=0.55)
        ax_bar.set_xlim(0, 1.15)
        ax_bar.set_xticks([])
        ax_bar.set_yticks(range(len(names)))
        ax_bar.set_yticklabels(names, color=TEXT, fontsize=9)
        for i, s in enumerate(statuses):
            ax_bar.text(1.03, i, str(s.get("status", "")).upper(), va="center", ha="left",
                        color=STATUS_COLORS.get(s.get("status"), TEXT_2),
                        fontsize=8, fontweight="bold")
        _style_ax(ax_bar, title="Per-source status")

        ax_panel.set_facecolor(CARD)
        ax_panel.axis("off")
        pct_color = ACCENT if pct == 100 else (DEGRADED if pct else CRITICAL)
        ax_panel.text(0.02, 0.55, f"{pct}%", color=pct_color, fontsize=20,
                      fontweight="bold", transform=ax_panel.transAxes)
        ax_panel.text(0.02, 0.24, "sources operational", color=TEXT_2, fontsize=10,
                      transform=ax_panel.transAxes)
        ax_panel.text(0.45, 0.55, f"{ok}/{total}", color=TEXT, fontsize=12,
                      transform=ax_panel.transAxes)
        ax_panel.text(0.45, 0.24, "operational / total", color=TEXT_2, fontsize=10,
                      transform=ax_panel.transAxes)

        _title(fig, f"Source analytics  ·  {BRAND_SHORT} SOC  ·  {_utc_stamp()}")
        _save(fig, path)

    return cached_render(cache, "source_dashboard", payload, out_path, render)


def generate_blocklist_chart(blocked: Sequence[Dict[str, Any]], out_path: Path,
                             cache: Optional[GraphicsCache] = None) -> Optional[Path]:
    """Active vs expired donut + top blocked IPs by risk score + count panel."""
    out_path = Path(out_path)
    cache = cache or GraphicsCache(out_path.parent.parent)
    active = sum(1 for b in blocked if b.get("active"))
    expired = len(blocked) - active
    total = len(blocked)
    payload = {"active": active, "expired": expired,
               "blocked": sorted(blocked, key=lambda b: float(b.get("risk_score") or 0),
                                 reverse=True)[:6]}

    def render(path: Path) -> None:
        fig = _new_fig()
        _container(fig)
        gs = fig.add_gridspec(2, 2, height_ratios=[1.35, 1], hspace=0.22, wspace=0.14,
                              left=0.04, right=0.96, top=0.88, bottom=0.12)
        ax_donut = fig.add_subplot(gs[0, 0])
        ax_bar = fig.add_subplot(gs[0, 1])
        ax_panel = fig.add_subplot(gs[1, :])

        _pie(ax_donut, [active, expired], ["Active", "Expired"],
             [CRITICAL, TEXT_2], "Blocked IPs (simulation)")

        scored = sorted(blocked, key=lambda b: float(b.get("risk_score") or 0),
                        reverse=True)[:6]
        ips = [b.get("ip", "—") for b in scored] or ["—"]
        scores = [float(b.get("risk_score") or 0) for b in scored] or [0]
        ax_bar.barh(ips, scores, color=HIGH, height=0.55)
        ax_bar.invert_yaxis()
        xmax = max(scores) * 1.4 if max(scores) else 1
        ax_bar.set_xlim(0, xmax)
        ax_bar.set_yticks(range(len(ips)))
        ax_bar.set_yticklabels(ips, color=TEXT, fontsize=8)
        ax_bar.set_xlabel("Risk score", color=TEXT, fontsize=9)
        for i, v in enumerate(scores):
            ax_bar.text(v + xmax * 0.02, i, f"{v:.1f}", va="center", color=TEXT, fontsize=8)
        _style_ax(ax_bar, title="Top blocked IPs by risk score")

        ax_panel.set_facecolor(CARD)
        ax_panel.axis("off")
        ax_panel.text(0.02, 0.62, f"{total}", color=TEXT, fontsize=16,
                      fontweight="bold", transform=ax_panel.transAxes)
        ax_panel.text(0.02, 0.30, "blocked IPs total", color=TEXT_2, fontsize=10,
                      transform=ax_panel.transAxes)
        ax_panel.text(0.42, 0.62, f"{active}", color=CRITICAL, fontsize=12,
                      transform=ax_panel.transAxes)
        ax_panel.text(0.42, 0.30, "active", color=TEXT_2, fontsize=10,
                      transform=ax_panel.transAxes)
        ax_panel.text(0.70, 0.62, f"{expired}", color=TEXT_2, fontsize=12,
                      transform=ax_panel.transAxes)
        ax_panel.text(0.70, 0.30, "expired", color=TEXT_2, fontsize=10,
                      transform=ax_panel.transAxes)

        _title(fig, f"Blocklist analytics  ·  {BRAND_SHORT} SOC  ·  {_utc_stamp()}")
        _save(fig, path)

    return cached_render(cache, "blocklist_chart", payload, out_path, render)


def generate_main_dashboard(stats: Dict[str, Any], statuses: Sequence[Dict[str, Any]],
                            blocked: Sequence[Dict[str, Any]], out_path: Path,
                            cache: Optional[GraphicsCache] = None) -> Optional[Path]:
    """2×2 unified SOC overview: threats, types, sources, blocklist."""
    out_path = Path(out_path)
    cache = cache or GraphicsCache(out_path.parent.parent)
    total = int(stats.get("total", 0))
    by_level = stats.get("by_level") or {}
    by_type = stats.get("by_type") or {}
    events = int(stats.get("events", 0))
    ok = sum(1 for s in statuses if s.get("status") == "ok")
    partial = sum(1 for s in statuses if s.get("status") == "partial")
    offline = sum(1 for s in statuses if s.get("status") not in ("ok", "partial"))
    n_active = sum(1 for b in blocked if b.get("active"))
    n_expired = len(blocked) - n_active
    payload = {"total": total, "by_level": by_level, "by_type": by_type, "events": events,
               "ok": ok, "partial": partial, "offline": offline,
               "blocked": sorted(blocked, key=lambda b: float(b.get("risk_score") or 0),
                                 reverse=True)[:5]}

    def render(path: Path) -> None:
        fig = _new_fig()
        _container(fig)
        gs = fig.add_gridspec(3, 2, height_ratios=[1, 1, 0.5], hspace=0.26, wspace=0.14,
                              left=0.04, right=0.96, top=0.86, bottom=0.08)
        ax_level = fig.add_subplot(gs[0, 0])
        ax_type = fig.add_subplot(gs[0, 1])
        ax_source = fig.add_subplot(gs[1, 0])
        ax_block = fig.add_subplot(gs[1, 1])
        ax_panel = fig.add_subplot(gs[2, :])

        labels = [LEVEL_LABELS[lvl] for lvl in LEVEL_ORDER]
        sizes = [int(by_level.get(lvl, 0)) for lvl in LEVEL_ORDER]
        colors = [LEVEL_COLORS[lvl] for lvl in LEVEL_ORDER]
        _pie(ax_level, sizes, labels, colors, "Threats by level")

        kinds = [("ip", "IP"), ("vulnerability", "Vulnerability")]
        vals = [int(by_type.get(k, 0)) for k, _ in kinds]
        names = [k[1] for k in kinds]
        ax_type.barh(names, vals, color=[ACCENT, TEXT_2], height=0.5)
        ax_type.invert_yaxis()
        xmax = max(vals) * 1.4 if max(vals) else 1
        ax_type.set_xlim(0, xmax)
        ax_type.set_yticks(range(len(names)))
        ax_type.set_yticklabels(names, color=TEXT, fontsize=8)
        for i, v in enumerate(vals):
            ax_type.text(v + xmax * 0.02, i, str(v), va="center", color=TEXT, fontsize=8)
        _style_ax(ax_type, title="Threats by type")

        _pie(ax_source, [ok, partial, offline],
             ["OK", "Partial", "Offline"], [ACCENT, DEGRADED, CRITICAL], "Source health")

        scored = sorted(blocked, key=lambda b: float(b.get("risk_score") or 0),
                        reverse=True)[:5]
        ips = [b.get("ip", "—") for b in scored] or ["—"]
        scores = [float(b.get("risk_score") or 0) for b in scored] or [0]
        ax_block.barh(ips, scores, color=HIGH, height=0.5)
        ax_block.invert_yaxis()
        xmax = max(scores) * 1.4 if max(scores) else 1
        ax_block.set_xlim(0, xmax)
        ax_block.set_yticks(range(len(ips)))
        ax_block.set_yticklabels(ips, color=TEXT, fontsize=7)
        for i, v in enumerate(scores):
            ax_block.text(v + xmax * 0.02, i, f"{v:.0f}", va="center", color=TEXT, fontsize=7)
        _style_ax(ax_block, title="Top blocked IPs (risk)")

        ax_panel.set_facecolor(CARD)
        ax_panel.axis("off")
        ax_panel.text(0.02, 0.5, f"{total} total threats   ·   {events} events   ·   "
                      f"{ok}/{len(statuses)} sources operational   ·   "
                      f"{n_active} active / {n_expired} blocked IPs (sim)",
                      color=TEXT, fontsize=11, transform=ax_panel.transAxes, va="center")

        _title(fig, f"{BRAND_SHORT} SOC — unified dashboard  ·  {_utc_stamp()}")
        _save(fig, path)

    return cached_render(cache, "main_dashboard", payload, out_path, render)


__all__ += [
    "generate_threat_chart", "generate_source_dashboard", "generate_blocklist_chart",
    "generate_main_dashboard",
]


# ------------------------------------------------------------------- Pillow event cards
def _render_event_card(out_path: Path, *, severity: str, title: str, subtitle: str,
                       when: str, fields: List[Tuple[str, str, bool]]) -> None:
    """Draw a single dark-themed security event card to ``out_path`` (PNG).

    ``fields`` is a list of ``(label, value, mono)`` tuples; ``mono`` values
    (IPs, CVEs, hashes, timestamps) are rendered in the monospace font.
    """
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    color = SEVERITY_COLORS.get(severity, ACCENT)

    img = Image.new("RGB", (CARD_W, CARD_H), BG)
    d = ImageDraw.Draw(img)

    # Left accent bar.
    d.rectangle([0, 0, 20, CARD_H], fill=color)

    # Severity chip (top right).
    chip_text = f" {severity.upper()} "
    cf = _pil_font(15, mono=True)
    cw = d.textlength(chip_text, font=cf)
    cx = CARD_W - PAD - cw - 22
    cy = PAD + 8
    d.rounded_rectangle([cx - 10, cy - 5, cx + cw + 10, cy + 25], radius=11,
                        fill=CARD_2, outline=color, width=2)
    d.text((cx, cy), chip_text, font=cf, fill=color)

    # Title + subtitle.
    d.text((PAD, PAD), title, font=_pil_font(22, mono=False), fill=TEXT)
    d.text((PAD, PAD + 32), subtitle, font=_pil_font(13, mono=False), fill=TEXT_2)

    # Divider.
    d.line([(PAD, PAD + 60), (CARD_W - PAD, PAD + 60)], fill=CARD_2, width=2)

    # Footer: timestamp (left, mono) and brand (right).
    d.text((PAD, CARD_H - PAD - 14), f"UTC {when}", font=_pil_font(12, mono=True),
           fill=TEXT_2)
    d.text((CARD_W - PAD, CARD_H - PAD - 14), BRAND_SHORT, font=_pil_font(12, mono=False),
           fill=TEXT_2, anchor="ra")

    # Fields.
    y = PAD + 82
    row_h = 44
    label_font = _pil_font(12, mono=False)
    max_label_w = 164.0
    value_x = PAD + 190
    max_value_w = CARD_W - PAD - value_x - 10
    bottom = CARD_H - PAD - 18
    for label, value, mono in fields:
        if y > bottom:
            break
        d.text((PAD, y), _fit(label, label_font, max_label_w, d), font=label_font,
               fill=TEXT_2)
        vf = _pil_font(15, mono=mono)
        d.text((value_x, y), _fit(str(value), vf, max_value_w, d), font=vf, fill=TEXT)
        y += row_h

    img.save(out_path, format="PNG")
    logger.debug("Event card saved: %s", out_path)


def _event_render(cache: GraphicsCache, kind: str, data: Dict[str, Any],
                  out_path: Path, title: str, subtitle: str,
                  fields: List[Tuple[str, str, bool]], severity: str) -> Optional[Path]:
    out_path = Path(out_path)
    event_id = str(data.get("id") or data.get("indicator") or "event")
    payload = {"kind": kind, "event_id": event_id, "data": data}
    when = str(data.get("first_seen") or data.get("timestamp") or _utc_stamp())

    def render(path: Path) -> None:
        _render_event_card(path, severity=severity, title=title, subtitle=subtitle,
                           when=when, fields=fields)

    return cached_render(cache, kind, payload, out_path, render)


def generate_threat_event(data: Dict[str, Any], out_path: Path,
                          cache: Optional[GraphicsCache] = None) -> Optional[Path]:
    """Pillow security-event card for a detected threat (risk level → severity)."""
    out_path = Path(out_path)
    cache = cache or GraphicsCache(out_path.parent.parent)
    tid = str(data.get("id", data.get("indicator", "event")))
    fields = [
        ("Indicator", str(data.get("indicator", "—")), True),
        ("Type", str(data.get("type", "—")), False),
        ("Risk level", str(data.get("risk_level", "—")).capitalize(), False),
        ("Risk score", f"{float(data.get('risk_score') or 0):.1f}", False),
        ("Title", str(data.get("title", "—"))[:90], False),
        ("Hosts", " · ".join(str(h) for h in (data.get("hosts") or []))[:90] or "—", True),
        ("Related IPs", " · ".join(str(i) for i in (data.get("related_ips") or []))[:90]
         or "—", True),
    ]
    return _event_render(cache, "threat_event", data, out_path,
                         title=str(data.get("title", "Threat event")),
                         subtitle=f"Threat · id {tid}",
                         fields=fields,
                         severity=str(data.get("risk_level", "medium")))


def generate_ip_event(data: Dict[str, Any], out_path: Path,
                      cache: Optional[GraphicsCache] = None) -> Optional[Path]:
    """Pillow security-event card for a suspicious IP event."""
    out_path = Path(out_path)
    cache = cache or GraphicsCache(out_path.parent.parent)
    ip = str(data.get("ip", data.get("indicator", "—")))
    fields = [
        ("IP address", ip, True),
        ("Events", str(data.get("events", data.get("count", "—"))), False),
        ("Risk score", f"{float(data.get('risk_score') or 0):.1f}", False),
        ("Source", str(data.get("source", "Suricata")), False),
        ("First seen", str(data.get("first_seen", "—"))[:40], True),
    ]
    severity = str(data.get("risk_level", "medium"))
    return _event_render(cache, "ip_event", data, out_path,
                         title=f"Suspicious IP · {ip}",
                         subtitle="IP event",
                         fields=fields,
                         severity=severity)


def generate_vulnerability_event(data: Dict[str, Any], out_path: Path,
                                 cache: Optional[GraphicsCache] = None) -> Optional[Path]:
    """Pillow security-event card for a vulnerability event."""
    out_path = Path(out_path)
    cache = cache or GraphicsCache(out_path.parent.parent)
    cve = str(data.get("id", data.get("cve", "—")))
    cvss = data.get("cvss")
    cvss_text = f"{cvss:.1f}" if isinstance(cvss, (int, float)) else "—"
    fields = [
        ("CVE", cve, True),
        ("CVSS", cvss_text, False),
        ("Title", str(data.get("title", "—"))[:90], False),
        ("Hosts", " · ".join(str(h) for h in (data.get("hosts") or []))[:90] or "—", True),
        ("Software", " · ".join(str(s) for s in (data.get("software") or []))[:90] or "—", True),
    ]
    severity = "high" if isinstance(cvss, (int, float)) and cvss >= 7 else (
        "critical" if isinstance(cvss, (int, float)) and cvss >= 9 else "medium")
    return _event_render(cache, "vulnerability_event", data, out_path,
                         title=f"Vulnerability · {cve}",
                         subtitle="Vulnerability event",
                         fields=fields,
                         severity=severity)


def generate_incident_card(data: Dict[str, Any], out_path: Path,
                           cache: Optional[GraphicsCache] = None) -> Optional[Path]:
    """Pillow free-form incident card from arbitrary ``data`` fields."""
    out_path = Path(out_path)
    cache = cache or GraphicsCache(out_path.parent.parent)
    fields = []
    for key in ("indicator", "ip", "cve", "id", "title", "risk_level", "risk_score",
                "source", "events", "hosts", "related_ips", "software"):
        if key in data and data[key] is not None:
            val = data[key]
            if isinstance(val, (list, tuple)):
                val = " · ".join(str(v) for v in val)
            fields.append((key.replace("_", " ").capitalize(), str(val)[:90],
                           key in ("indicator", "ip", "cve", "hosts", "related_ips")))
    return _event_render(cache, "incident_card", data, out_path,
                         title=str(data.get("title", "Security incident")),
                         subtitle="Incident card",
                         fields=fields,
                         severity=str(data.get("severity", data.get("risk_level", "medium"))))


__all__ += [
    "generate_threat_event", "generate_ip_event", "generate_vulnerability_event",
    "generate_incident_card",
]
