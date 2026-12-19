"""MANIFEST SOC shared design system.

Single source of truth for colors, typography and sizing used by both the
scanner charts (``threatmon/charts.py``) and the Telegram bot graphics
(``threatmon/bot_graphics.py``, ``threatmon/graphics.py``).

Every scanner and Telegram image must use this visual identity so the server-side
scanner and the Telegram SOC bot speak the same dark cybersecurity language.
"""

from __future__ import annotations

# ------------------------------------------------------------------- palette
BG = "#101820"        # figure / card background
CARD = "#1C2933"      # panel background
CARD_2 = "#263640"    # secondary panel / header band
ACCENT = "#42D6A0"    # primary accent (ok / operational)
TEXT = "#E6EDF3"      # primary text
TEXT_2 = "#91A3B1"    # secondary text
CRITICAL = "#FF5D62"
HIGH = "#FFAA45"
MEDIUM = "#E9CB56"
LOW = "#A0AAB4"
DEGRADED = "#F0B429"    # amber — degraded / partial-offline status
BLUE = "#6BA3D9"        # muted blue — informational elements

LEVEL_ORDER = ["critical", "high", "medium", "low"]
LEVEL_COLORS = {
    "critical": CRITICAL,
    "high": HIGH,
    "medium": MEDIUM,
    "low": LOW,
}

LEVEL_LABELS = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
}

STATUS_COLORS = {
    "ok": ACCENT,            # ONLINE — subtle green
    "partial": DEGRADED,     # DEGRADED — amber
    "disabled": TEXT_2,      # UNKNOWN — neutral gray
    "unavailable": CRITICAL, # OFFLINE — restrained red
    "missing": TEXT_2,       # UNKNOWN — neutral gray
    "empty": TEXT_2,         # UNKNOWN — neutral gray
    "corrupted": CRITICAL,   # OFFLINE — restrained red
    "error": CRITICAL,       # OFFLINE — restrained red
    "informational": BLUE,   # Informational — muted blue
}

# ------------------------------------------------------------------- typography
# Monospace is used for IP addresses, CVEs, hashes and timestamps everywhere.
FONT_SANS = "DejaVu Sans"
FONT_MONO = "DejaVu Sans Mono"

# ------------------------------------------------------------------- sizing
DPI = 150
FIG_W, FIG_H = 12.0, 6.75            # 1800 x 1012 px @ 150 dpi
THEME_VERSION = "2"                  # part of every cache key; bump on design change

BRAND = "MANIFEST THREAT MONITOR"
BRAND_SHORT = "MANIFEST"

__all__ = [
    "BG", "CARD", "CARD_2", "ACCENT", "TEXT", "TEXT_2",
    "CRITICAL", "HIGH", "MEDIUM", "LOW", "DEGRADED", "BLUE",
    "LEVEL_ORDER", "LEVEL_COLORS", "LEVEL_LABELS", "STATUS_COLORS",
    "FONT_SANS", "FONT_MONO",
    "DPI", "FIG_W", "FIG_H", "THEME_VERSION", "BRAND", "BRAND_SHORT",
]
