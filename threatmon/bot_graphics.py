"""Programmatic PNG dashboards for the Telegram bot SOC interface.

Thin backward-compatible wrapper around :mod:`threatmon.graphics`.  Canonical
rendering (content-hash cache, shared render lock, Matplotlib analytics) lives
in ``threatmon/graphics.py`` under the ``generate_*`` names; this module exposes
the historical ``make_*`` names that ``telegram_bot.py`` already imports so no
caller changes are required.

All charts are drawn from real application data — never mock data — using
matplotlib (Agg) with the dark SOC theme.  Every function returns the saved
:class:`~pathlib.Path` or ``None`` on failure, so a chart problem never crashes
the bot.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from . import graphics as _graphics
from .theme import (
    ACCENT,
    BG,
    BLUE,
    CARD,
    CARD_2,
    CRITICAL,
    DEGRADED,
    FIG_H,
    FIG_W,
    FONT_MONO,
    FONT_SANS,
    HIGH,
    LEVEL_COLORS,
    LEVEL_ORDER,
    LEVEL_LABELS,
    LOW,
    MEDIUM,
    STATUS_COLORS,
    TEXT,
    TEXT_2,
    THEME_VERSION,
)

# ------------------------------------------------------------------- canonical renderers
# The cache and the single render lock live in threatmon.graphics; these are the
# same callables exposed below under the legacy ``make_*`` names.
generate_threat_chart = _graphics.generate_threat_chart
generate_source_dashboard = _graphics.generate_source_dashboard
generate_blocklist_chart = _graphics.generate_blocklist_chart
generate_main_dashboard = _graphics.generate_main_dashboard

# ------------------------------------------------------------------- backward-compatible aliases (used by telegram_bot.py)
make_threat_overview_chart = _graphics.generate_threat_chart
make_source_analytics_chart = _graphics.generate_source_dashboard
make_blocklist_chart = _graphics.generate_blocklist_chart
make_main_dashboard = _graphics.generate_main_dashboard

__all__ = [
    "ACCENT", "BG", "BLUE", "CARD", "CARD_2", "CRITICAL", "DEGRADED", "FIG_H", "FIG_W",
    "FONT_MONO", "FONT_SANS", "HIGH", "LEVEL_COLORS", "LEVEL_ORDER",
    "LEVEL_LABELS", "LOW", "MEDIUM", "STATUS_COLORS", "TEXT", "TEXT_2",
    "THEME_VERSION",
    "generate_threat_chart", "generate_source_dashboard",
    "generate_blocklist_chart", "generate_main_dashboard",
    "make_threat_overview_chart", "make_source_analytics_chart",
    "make_blocklist_chart", "make_main_dashboard",
]
