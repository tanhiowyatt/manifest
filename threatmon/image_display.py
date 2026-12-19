"""Terminal image display for PNG charts.

Tries available terminal image methods in priority order:
  1. kitty  — ``kitty +kitten icat <path>`` (best native terminal rendering)
  2. sixel  — if ``$TERM`` contains ``sixel`` and an encoder exists
  3. xdg-open / open  — opens the default image viewer (fallback)
  4. none   — prints the file path so the user can open it manually

Never crashes: every attempt is wrapped in try/except; if all methods fail,
the absolute file path is printed and a warning is logged.
"""

from __future__ import annotations

import base64
import logging
import os
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional

logger = logging.getLogger(__name__)

def list_charts(output_dir: Path) -> List[Path]:
    """Return all PNG chart files directly in output_dir, sorted by name.

    Event cards live in ``output/events/`` subdirectories and are intentionally
    excluded — they are shown per-threat, not as a bulk chart list.
    Charts in other subdirectories (e.g. ``output/charts/``) are included.
    """
    output_dir = Path(output_dir)
    if not output_dir.is_dir():
        return []
    return sorted(
        p
        for p in output_dir.rglob("*.png")
        if p.is_file() and "events" not in p.parts
    )


def detect_image_method() -> str:
    """Return the best available terminal image display method.

    Returns one of: ``"kitty"``, ``"sixel"``, ``"xdg-open"``, ``"open"``, ``"none"``.
    """
    if shutil.which("kitty"):
        return "kitty"
    if shutil.which("kitten"):
        return "kitty"
    term = os.environ.get("TERM", "")
    if "sixel" in term and (shutil.which("img2sixel") or shutil.which("chafa")):
        return "sixel"
    if shutil.which("xdg-open"):
        return "xdg-open"
    if shutil.which("open"):
        return "open"
    return "none"


def _display_with_kitty(path: Path) -> bool:
    """Display image using kitty's icat protocol."""
    cmd = ["kitty", "+kitten", "icat", str(path)]
    if not shutil.which("kitty"):
        cmd = ["kitten", "icat", str(path)]
    try:
        subprocess.run(cmd, check=True, timeout=30)
        return True
    except (subprocess.SubprocessError, OSError, FileNotFoundError) as exc:
        logger.debug("kitty image display failed: %s", exc)
        return False


def _display_with_sixel(path: Path) -> bool:
    """Display image using sixel escape sequences."""
    encoder = shutil.which("img2sixel") or shutil.which("chafa")
    if not encoder:
        return False
    try:
        if encoder == "chafa":
            # chafa can output sixel directly
            result = subprocess.run(
                [encoder, "--format=sixel", str(path)],
                capture_output=True, timeout=30,
            )
        else:
            result = subprocess.run(
                [encoder, str(path)],
                capture_output=True, timeout=30,
            )
        if result.returncode == 0 and result.stdout:
            # Emit sixel data to stdout
            import sys as _sys
            _sys.stdout.buffer.write(result.stdout)
            _sys.stdout.buffer.flush()
            return True
    except (subprocess.SubprocessError, OSError, FileNotFoundError) as exc:
        logger.debug("sixel image display failed: %s", exc)
    return False


def _display_with_viewer(path: Path) -> bool:
    """Open image with the default viewer (xdg-open on Linux, open on macOS)."""
    viewer = shutil.which("xdg-open") or shutil.which("open")
    if not viewer:
        return False
    try:
        subprocess.run([viewer, str(path)], check=False, timeout=10)
        return True
    except (subprocess.SubprocessError, OSError, FileNotFoundError) as exc:
        logger.debug("image viewer launch failed: %s", exc)
        return False


def display_image(path: Path) -> None:
    """Display a PNG image in the terminal using the best available method.

    Falls back to printing the absolute file path if no display method works.
    """
    path = Path(path)
    if not path.exists():
        logger.warning("Image file not found: %s", path)
        print(f"Image file not found: {path}")
        return

    method = detect_image_method()
    if method == "kitty" and _display_with_kitty(path):
        return
    if method == "sixel" and _display_with_sixel(path):
        return
    if method in ("xdg-open", "open") and _display_with_viewer(path):
        return

    logger.info("No terminal image viewer available for %s", path)
    print(f"Image display not supported in this terminal. File: {path.resolve()}")


def display_charts(output_dir: Path) -> None:
    """Display all generated charts in output_dir."""
    output_dir = Path(output_dir)
    for chart_path in list_charts(output_dir):
        display_image(chart_path)
