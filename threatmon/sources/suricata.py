"""Source 1: Suricata event log in EVE JSON format.

Usually this is ``eve.json``, where each line is a separate JSON object
(alert, dns, http, flow, ssh, tls… events). Also supports the variant where
the whole file is a JSON array of events.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List

logger = logging.getLogger(__name__)

# Number of corrupted lines to show in detail in the log (the rest — only as a counter).
_MAX_REPORTED_BAD_LINES = 5

STATUS = {
    "ok": "read",
    "partial": "read partially (damaged lines present)",
    "missing": "file not found",
    "empty": "file empty",
    "corrupted": "file corrupted — no valid events",
    "error": "read error",
}


@dataclass
class LogLoadResult:
    path: Path
    status: str
    events: List[Dict[str, Any]] = field(default_factory=list)
    total_lines: int = 0
    bad_lines: int = 0
    message: str = ""
    new_offset: int = 0

    @property
    def available(self) -> bool:
        return bool(self.events)

    def summary(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "description": STATUS.get(self.status, self.status),
            "events": len(self.events),
            "lines": self.total_lines,
            "bad_lines": self.bad_lines,
            "message": self.message,
        }


def _is_event(obj: Any) -> bool:
    return isinstance(obj, dict) and bool(obj.get("event_type"))


def load_eve_log(path: Path, offset: int = 0) -> LogLoadResult:
    """Loads events. Never raises: errors are described in the status.

    If ``offset`` > 0, reading starts from that byte position (only new lines
    are read). Useful for ``only_new_logs`` mode.
    """
    path = Path(path)
    if not path.exists():
        return LogLoadResult(path, "missing", message=f"log file not found: {path}", new_offset=0)
    if path.is_dir():
        return LogLoadResult(path, "error", message=f"expected a file, got a directory: {path}", new_offset=0)

    # --- read from offset or from the beginning ---
    if offset > 0:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(offset)
                text = f.read()
        except OSError as exc:
            return LogLoadResult(path, "error", message=f"failed to read {path}: {exc}", new_offset=offset)
    else:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return LogLoadResult(path, "error", message=f"failed to read {path}: {exc}", new_offset=0)

    if not text.strip():
        try:
            size = path.stat().st_size
        except OSError:
            size = offset
        return LogLoadResult(path, "empty", message=f"log file is empty: {path}", new_offset=size)

    stripped = text.lstrip()
    if stripped.startswith("["):
        result = _load_json_array(path, stripped)
        if result is not None:
            # JSON array: offset not applicable, return file size as new_offset
            try:
                size = path.stat().st_size
            except OSError:
                size = offset
            # Replace new_offset in the result
            return LogLoadResult(
                result.path, result.status, result.events, result.total_lines,
                result.bad_lines, result.message, new_offset=size,
            )

    events: List[Dict[str, Any]] = []
    total = bad = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        total += 1
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            bad += 1
            if bad <= _MAX_REPORTED_BAD_LINES:
                logger.warning("[Suricata] line %d damaged (%s) — skipped", lineno, exc.msg)
            continue
        if not _is_event(obj):
            bad += 1
            if bad <= _MAX_REPORTED_BAD_LINES:
                logger.warning("[Suricata] line %d does not look like an EVE event (no event_type) — skipped", lineno)
            continue
        events.append(obj)

    if bad > _MAX_REPORTED_BAD_LINES:
        logger.warning("[Suricata] total damaged lines skipped: %d", bad)
    if not events:
        try:
            size = path.stat().st_size
        except OSError:
            size = offset
        return LogLoadResult(path, "corrupted", [], total, bad,
                             f"no valid EVE events in file {path.name}", new_offset=size)
    status = "partial" if bad else "ok"
    message = f"{bad} damaged lines skipped out of {total}" if bad else ""
    try:
        size = path.stat().st_size
    except OSError:
        size = offset
    return LogLoadResult(path, status, events, total, bad, message, new_offset=size)


def _load_json_array(path: Path, text: str):
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None  # it might still be line-by-line format — we'll parse it below
    if not isinstance(data, list):
        return None
    events = [obj for obj in data if _is_event(obj)]
    bad = len(data) - len(events)
    if not events:
        return LogLoadResult(path, "corrupted", [], len(data), bad,
                             f"no valid EVE events in file {path.name}")
    return LogLoadResult(path, "partial" if bad else "ok", events, len(data), bad,
                         f"skipped {bad} malformed elements" if bad else "")
