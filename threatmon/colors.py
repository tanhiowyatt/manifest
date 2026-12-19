"""ANSI color helpers for terminal output.

Uses :mod:`colorama` so colors work on Windows terminals too.  All helpers return
wrapped strings; callers are responsible for printing them (or passing through
an ``out`` callable).  When stdout is not a TTY (piped/redirected), `supports_color`
is False and every helper returns the plain text unchanged — safe for logs and CI.
"""

from __future__ import annotations

import re
import sys

try:
    from colorama import Fore, Style, init as _colorama_init

    _colorama_init(autoreset=False)
    _HAS_COLORAMA = True
except ImportError:  # pragma: no cover — colorama is a hard dependency
    class _Dummy:  # fallback if colorama somehow missing
        RED = YELLOW = GREEN = CYAN = WHITE = RESET = BRIGHT = DIM = RESET_ALL = ""

    Fore = _Dummy()  # type: ignore[assignment, misc]
    Style = _Dummy()  # type: ignore[assignment, misc]
    _HAS_COLORAMA = False

RESET = Style.RESET_ALL
BRIGHT = Style.BRIGHT
DIM = Style.DIM

_ANSI_RE = re.compile(r"\033\[[0-9;]*m")

SUPPORTS_COLOR = _HAS_COLORAMA and hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _visible_len(text: str) -> int:
    """Length of *text* with ANSI escape sequences stripped."""
    return len(_ANSI_RE.sub("", text))


def _wrap(text: str, code: str) -> str:
    return f"{code}{text}{RESET}" if SUPPORTS_COLOR else text


def pad(text: str, width: int) -> str:
    """Pad *text* to *width* counting only visible (non-ANSI) characters."""
    visible = _visible_len(text)
    if visible >= width:
        return text
    return text + " " * (width - visible)


# --- semantic colors --------------------------------------------------------

OK = lambda t: _wrap(t, Fore.GREEN)
WARN = lambda t: _wrap(t, Fore.YELLOW)
ERR = lambda t: _wrap(t, Fore.RED + Style.BRIGHT)
INFO = lambda t: _wrap(t, Fore.CYAN)
MUTED = lambda t: _wrap(t, Fore.WHITE + Style.DIM)

# --- threat risk levels -----------------------------------------------------

LEVEL_COLORS = {
    "critical": Fore.RED + Style.BRIGHT,
    "high": Fore.YELLOW + Style.BRIGHT,
    "medium": Fore.YELLOW,
    "low": Fore.WHITE + Style.DIM,
}


def level(level_name: str) -> str:
    """Return a risk-level name wrapped in its severity color."""
    return _wrap(level_name, LEVEL_COLORS.get(level_name.lower(), ""))

# --- source statuses --------------------------------------------------------

STATUS_COLORS = {
    "ok": Fore.GREEN,
    "partial": Fore.YELLOW,
    "disabled": Fore.WHITE + Style.DIM,
    "unavailable": Fore.RED,
    "missing": Fore.WHITE + Style.DIM,
    "corrupted": Fore.RED,
    "error": Fore.RED + Style.BRIGHT,
    "informational": Fore.CYAN,
}


def status(status_name: str) -> str:
    """Return a source-status name wrapped in its status color."""
    return _wrap(status_name, STATUS_COLORS.get(status_name.lower(), ""))

# --- progress bar -----------------------------------------------------------

def progress_bar(current: int, total: int, width: int = 20) -> str:
    """Return a text progress bar string, e.g. ``[████░░░░░░░░░░░░]  20%``."""
    filled = int(width * current / total)
    bar = "█" * filled + "░" * (width - filled)
    pct = int(100 * current / total)
    return f"[{bar}] {pct:3d}%"
