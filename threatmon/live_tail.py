"""Live tailing of Suricata EVE log files — separate from the analysis pipeline.

Reads new lines appended to the log file since a byte offset, without invoking
VirusTotal/Vulners/Telegram or the full correlation pipeline.  Used by the
``--live`` CLI flag and by the interactive menu's "view live logs" option.

Optionally also tails an analytics log (e.g. incidents.log) so analytics
events (threat detections, IP blocks, notifications) are shown alongside
Suricata events with distinct prefixes:

    [S] <Suricata event>
    [A] <analytics event>

Offset tracking: after each read the current file position is saved.  On the
next iteration we seek back to that position and read any newly appended bytes.
If a file has been truncated or rotated (current size < saved offset), the
offset is reset to 0 and reading restarts from the beginning.

Quit: press ``q`` (or Ctrl+C) to stop tailing and return.
"""

from __future__ import annotations

import logging
import os
import select
import sys
import termios
import threading
import tty
from pathlib import Path
from typing import Callable, Optional

logger = logging.getLogger(__name__)


class LiveTailer:
    """Tail a Suricata EVE JSON log file with byte-offset tracking."""

    def __init__(self, log_path: Path, interval: float = 1.0,
                 analytics_path: Optional[Path] = None) -> None:
        self.log_path = Path(log_path)
        self.analytics_path = Path(analytics_path) if analytics_path else None
        self.interval = max(0.1, float(interval))
        self._offset = 0
        self._analytics_offset = 0
        self._stop = threading.Event()

    @property
    def offset(self) -> int:
        return self._offset

    def stop(self) -> None:
        """Request the tail loop to stop (thread-safe)."""
        self._stop.set()

    def tail_once(self, out: Optional[Callable[[str], None]] = None) -> int:
        """Read and emit all currently-available new lines once.

        Returns the number of lines read.  Does not block waiting for new data.
        Suricata events are prefixed with ``[S]``, analytics events with ``[A]``.
        """
        out = out or print
        lines_read = 0

        # --- Suricata events ---
        lines_read += self._tail_file_once(self.log_path, "suricata", out)

        # --- Analytics events ---
        if self.analytics_path is not None:
            lines_read += self._tail_file_once(self.analytics_path, "analytics", out)

        return lines_read

    def _tail_file_once(self, path: Path, kind: str,
                        out: Callable[[str], None]) -> int:
        """Read new lines from a single file with offset tracking.

        ``kind`` is either ``"suricata"`` or ``"analytics"`` and determines
        which offset slot and display prefix to use.
        """
        if kind == "suricata":
            offset = self._offset
            prefix = "[S]"
        else:
            offset = self._analytics_offset
            prefix = "[A]"

        lines_read = 0
        try:
            # Check for truncation/rotation before reading
            try:
                size = os.path.getsize(path)
            except OSError:
                size = offset
            if size < offset:
                logger.debug("Log file truncated/rotated — resetting offset to 0: %s", path)
                offset = 0
                if kind == "suricata":
                    self._offset = 0
                else:
                    self._analytics_offset = 0

            with open(path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(offset)
                while True:
                    line = f.readline()
                    if not line:
                        break
                    line = line.rstrip("\n\r")
                    if line:
                        out(f"{prefix} {line}")
                        lines_read += 1
                final_offset = f.tell()
                if kind == "suricata":
                    self._offset = final_offset
                else:
                    self._analytics_offset = final_offset
        except FileNotFoundError:
            if kind == "suricata":
                logger.warning("Log file not found: %s", self.log_path)
        except OSError as exc:
            logger.error("Error reading log file %s: %s", path, exc)
        return lines_read

    def _key_available(self, timeout: float) -> Optional[str]:
        """Check stdin for a keypress within ``timeout`` seconds (Unix only).

        Returns the pressed character or ``None`` if nothing was pressed.
        Requires stdin to be a TTY in cbreak mode.
        """
        if not sys.stdin.isatty():
            return None
        try:
            ready, _, _ = select.select([sys.stdin], [], [], timeout)
            if ready:
                return sys.stdin.read(1)
        except (OSError, ValueError):
            pass
        return None

    def start(self, out: Optional[Callable[[str], None]] = None,
              max_lines: Optional[int] = None) -> int:
        """Block until ``stop()`` is called, emitting new lines as they appear.

        Returns the total number of lines read.  ``max_lines`` stops after that
        many lines (useful for tests).  Pressing ``q`` or Ctrl+C stops.
        """
        out = out or print
        total = 0
        logger.info("Live tailing %s (q or Ctrl+C to stop)", self.log_path)

        old_settings = None
        if sys.stdin.isatty():
            try:
                old_settings = termios.tcgetattr(sys.stdin)
                tty.setcbreak(sys.stdin.fileno())
            except (termios.error, AttributeError):
                old_settings = None

        try:
            while not self._stop.is_set():
                n = self.tail_once(out)
                total += n
                if max_lines is not None and total >= max_lines:
                    break
                if n == 0:
                    key = self._key_available(self.interval)
                    if key == "q":
                        logger.info("Live tail stopped by 'q' key")
                        self.stop()
                        break
                    self._stop.wait(self.interval)
        except KeyboardInterrupt:
            logger.info("Live tail stopped by user")
        finally:
            if old_settings is not None:
                try:
                    termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_settings)
                except (termios.error, AttributeError):
                    pass
        return total


def tail_log(log_path: Path, interval: float = 1.0,
             out: Optional[Callable[[str], None]] = None,
             stop_event: Optional[threading.Event] = None) -> int:
    """Module-level convenience: tail ``log_path`` until ``stop_event`` is set.

    Returns total lines read.  If ``stop_event`` is None, a fresh Event is used
    (caller must stop it externally or press Ctrl+C).
    """
    tailer = LiveTailer(log_path, interval=interval)
    if stop_event is not None:
        # Wire the external stop_event to the tailer's stop flag
        def _watch() -> None:
            stop_event.wait()
            tailer.stop()
        watcher = threading.Thread(target=_watch, daemon=True)
        watcher.start()
    return tailer.start(out=out)
