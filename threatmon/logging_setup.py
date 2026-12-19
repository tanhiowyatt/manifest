"""Logging setup: console, log file, incident journal, and secret masking."""

from __future__ import annotations

import logging
import logging.handlers
import re
import sys
from pathlib import Path
from typing import IO, Iterable, List, Optional

JOURNAL_LOGGER = "threatmon.journal"
MAIN_LOG_NAME = "threat_monitor.log"
INCIDENTS_LOG_NAME = "incidents.log"

# Telegram bot token looks like 123456789:AAH...; it ends up in request URLs,
# and therefore in request exception texts — so we always mask it.
_TELEGRAM_TOKEN_RE = re.compile(r"\d{6,}:[A-Za-z0-9_-]{30,}")


def mask_secrets(text: str, secrets: Iterable[str] = ()) -> str:
    for secret in sorted({s for s in secrets if s and len(s) >= 6}, key=len, reverse=True):
        text = text.replace(secret, "***")
    return _TELEGRAM_TOKEN_RE.sub("***", text)


class MaskingFormatter(logging.Formatter):
    """Formatter that strips API keys and tokens from the final log record text."""

    def __init__(self, fmt: str, datefmt: Optional[str] = None, secrets: Iterable[str] = ()) -> None:
        super().__init__(fmt, datefmt)
        self.secrets: List[str] = list(secrets)

    def format(self, record: logging.LogRecord) -> str:
        return mask_secrets(super().format(record), self.secrets)


def _remove_own_handlers(logger: logging.Logger) -> None:
    for handler in list(logger.handlers):
        if getattr(handler, "_threatmon", False):
            logger.removeHandler(handler)
            handler.close()


def _mark(handler: logging.Handler) -> logging.Handler:
    handler._threatmon = True  # type: ignore[attr-defined]
    return handler


def setup_logging(
    logs_dir: Optional[Path] = None,
    log_file: Optional[Path] = None,
    verbosity: int = 0,
    secrets: Iterable[str] = (),
    stream: Optional[IO[str]] = None,
) -> Optional[Path]:
    """Enables logging.

    * console: INFO (``-v`` — DEBUG, ``-q`` — warnings and errors only);
    * log file — detailed operation log (1 MB rotation). Defaults to
      ``logs/threat_monitor.log`` inside ``logs_dir``, or to ``log_file`` if given;
    * ``logs/incidents.log`` — incident journal: one line per threat.

    Returns the path to the main log file or None if the file could not be created.
    """
    secrets = list(secrets)
    root = logging.getLogger()
    _remove_own_handlers(root)
    root.setLevel(logging.DEBUG)

    console_level = logging.INFO
    if verbosity > 0:
        console_level = logging.DEBUG
    elif verbosity < 0:
        console_level = logging.WARNING
    console = _mark(logging.StreamHandler(stream or sys.stdout))
    console.setLevel(console_level)
    console.setFormatter(MaskingFormatter("%(asctime)s %(levelname)-7s %(message)s", "%H:%M:%S", secrets))
    root.addHandler(console)

    journal = logging.getLogger(JOURNAL_LOGGER)
    _remove_own_handlers(journal)
    journal.setLevel(logging.INFO)
    journal.propagate = False  # incidents are written to files only; console has the summary table

    main_log: Optional[Path] = None
    log_dir: Optional[Path] = None
    try:
        if log_file is not None:
            log_file = Path(log_file).expanduser().resolve()
            log_dir = log_file.parent
            log_dir.mkdir(parents=True, exist_ok=True)
            main_log = log_file
        elif logs_dir is not None:
            logs_dir = Path(logs_dir)
            logs_dir.mkdir(parents=True, exist_ok=True)
            main_log = logs_dir / MAIN_LOG_NAME
            log_dir = logs_dir
        if log_dir is not None:
            file_handler = _mark(logging.handlers.RotatingFileHandler(
                main_log, maxBytes=1_000_000, backupCount=3, encoding="utf-8"))
            file_handler.setLevel(logging.DEBUG)
            file_handler.setFormatter(MaskingFormatter(
                "%(asctime)s [%(levelname)s] %(name)s: %(message)s", None, secrets))
            root.addHandler(file_handler)
            journal.addHandler(file_handler)

            incidents = _mark(logging.handlers.RotatingFileHandler(
                log_dir / INCIDENTS_LOG_NAME, maxBytes=1_000_000, backupCount=3, encoding="utf-8"))
            incidents.setFormatter(MaskingFormatter("%(asctime)s %(message)s", None, secrets))
            journal.addHandler(incidents)
    except OSError as exc:
        main_log = None
        logging.getLogger(__name__).warning(
            "Failed to create log files (%s) — console logging only", exc)

    for noisy in ("urllib3", "matplotlib", "PIL", "charset_normalizer"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    return main_log
