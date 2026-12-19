"""Watch mode: re-run analysis whenever the log file changes."""

from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Callable, Optional, Tuple

from .pipeline import RunResult, ThreatMonitor
from .utils import display_path

logger = logging.getLogger(__name__)


def _signature(path: Path) -> Optional[Tuple[int, int]]:
    try:
        stat = Path(path).stat()
    except OSError:
        return None
    return stat.st_size, stat.st_mtime_ns


def watch(monitor: ThreatMonitor, interval: float, *, stop_event: Optional[threading.Event] = None,
          max_cycles: Optional[int] = None,
          on_result: Optional[Callable[[RunResult], None]] = None) -> int:
    """Watches the log file and runs the pipeline when it changes.

    Already-handled threats are not re-acted upon (unless their level rose);
    file disappearance, truncation or rotation is survived — it just waits for new data.
    Stop with Ctrl+C (or stop_event in tests).
    """
    path = monitor.settings.log_path
    stop_event = stop_event or threading.Event()
    last: object = object()
    cycles = 0
    logger.info("Watch mode: watching %s every %g s (Ctrl+C to exit)", display_path(path), interval)
    try:
        while not stop_event.is_set():
            signature = _signature(path)
            if signature != last:
                if signature is None:
                    logger.warning("Log file %s unavailable — waiting for it to appear", display_path(path))
                else:
                    try:
                        result = monitor.run_once()
                        if on_result is not None:
                            on_result(result)
                    except Exception:  # noqa: BLE001 — monitoring must continue
                        logger.exception("Error during analysis — continuing watch")
                last = signature
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            stop_event.wait(interval)
    except KeyboardInterrupt:
        logger.info("Watch stopped by user")
    return 0
