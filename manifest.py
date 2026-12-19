#!/usr/bin/env python3
"""MANIFEST Threat Monitor — unified entry point.

Single entry point for the whole project.  Shows the interactive menu with
the program logo immediately at startup (no analysis runs up front).
Analysis is executed only when the user selects a menu option that needs it.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import signal
import sys
import termios
import threading
import time
import tty
from pathlib import Path
from typing import Callable, List, Optional

from threatmon import APP_NAME, __version__
from threatmon.config import REPORT_FORMATS, Settings, check_startup, load_settings
from threatmon.console import print_banner, print_summary, print_threat_list, print_threats
from threatmon.image_display import display_charts, display_image, list_charts
from threatmon.live_tail import LiveTailer
from threatmon.logging_setup import setup_logging
from threatmon.models import LEVELS, TYPE
from threatmon.notify import html_to_text
from threatmon.pipeline import RunResult, ThreatMonitor
from threatmon.response import Blocklist
from threatmon.watch import watch

logger = logging.getLogger(__name__)

# Menu sections: (header, [(shortcut, label, handler_name), ...])
# Section headers are rendered but not selectable.
_MENU_SECTIONS: list[tuple[str, list[tuple[str, str, str]]]] = [
    ("VIEW THREATS", [
        ("1", "View threats by risk level", "_view_by_level"),
        ("2", "View threats by type", "_view_by_type"),
        ("3", "Analytics", "_view_analytics"),
        ("4", "Search threats by IP / CVE", "_search_threats"),
        ("5", "Incident alerts", "_view_incident_alerts"),
    ]),
    ("REPORTS", [
        ("6", "View reports and charts", "_view_reports"),
        ("7", "Display image in terminal", "_view_image"),
    ]),
    ("ACTIONS", [
        ("8", "Re-run full analysis", "_rerun_analysis"),
        ("9", "Telegram notifications: {state}", "_toggle_notifications"),
        ("10", "Blocked IPs (simulation)", "_view_blocked"),
        ("11", "Clear auto-reports and charts", "_clear_auto_reports"),
        ("12", "Auto log generation: {state}", "_toggle_auto_log_gen"),
    ]),
    ("HELP", [
        ("h", "Help — all commands", "_show_help"),
        ("q", "Exit", "_exit"),
    ]),
]

# Flat option list for navigation; built from _MENU_SECTIONS.
_OPTIONS: list[tuple[str, str, str]] = []
_SECTION_STARTS: list[int] = []
_flat_idx = 0
for _header, _options in _MENU_SECTIONS:
    _SECTION_STARTS.append(_flat_idx)
    _OPTIONS.extend(_options)
    _flat_idx += len(_options)

_NOTIFY_IDX = next(
    (i for i, (_, _, h) in enumerate(_OPTIONS) if h == "_toggle_notifications"), None
)

# Auto log generation limits.
AUTO_LOG_GEN_LIMIT = 1000   # maximal number of auto-generated logs
try:
    AUTO_LOG_GEN_BATCH = int(os.getenv("AUTO_LOG_GEN_BATCH", "10"))  # alerts generated per tick (per minute)
except (TypeError, ValueError):
    AUTO_LOG_GEN_BATCH = 10
AUTO_LOG_GEN_MAX_ERRORS = 5  # stop generation after this many consecutive failures


EXAMPLES = """examples:
  python manifest.py                                  # open interactive menu
  python manifest.py --menu                           # same as above
  python manifest.py --offline                        # logs only: no API and no Telegram
  python manifest.py --dry-run                        # no Telegram sending (output/log only)
  python manifest.py --watch                          # watch the log (re-analyze on change)
  python manifest.py --category critical              # show only critical threats
  python manifest.py --category ip                    # show only IP-type threats
  python manifest.py --level high                     # show only high-risk threats
  python manifest.py --type vulnerability             # show only vulnerability threats
  python manifest.py --blocked                        # show blocked IPs (simulation)
  python manifest.py --live                           # live tail Suricata EVE log
  python manifest.py --image output/threats_chart.png # display chart in terminal

API keys are set in config/.env (sample — config/.env.example),
other settings — in config/config.json; command-line parameters take precedence."""


def overrides_from_args(args: argparse.Namespace) -> dict:
    """Command-line parameters as {"section.parameter": value} for load_settings()."""
    overrides: dict = {}
    if args.log:
        overrides["log_path"] = args.log.expanduser().resolve()
    if args.output:
        overrides["output_dir"] = args.output.expanduser().resolve()
    if args.report_format:
        overrides["report_format"] = args.report_format
    if args.cvss_threshold is not None:
        overrides["thresholds.cvss"] = args.cvss_threshold
    if args.alert_threshold is not None:
        overrides["thresholds.alerts_per_ip"] = args.alert_threshold
    if args.dns_threshold is not None:
        overrides["thresholds.dns_queries_per_ip"] = args.dns_threshold
    if args.interval is not None:
        overrides["watch_interval"] = args.interval
    if args.no_vt or args.offline:
        overrides["virustotal.enabled"] = False
    if args.no_vulners or args.offline:
        overrides["vulners.enabled"] = False
    if args.dry_run or args.offline:
        overrides["telegram.enabled"] = False
    if args.date_from:
        overrides["date_from"] = args.date_from
    if args.date_to:
        overrides["date_to"] = args.date_to
    if args.quiet:
        overrides["quiet"] = True
    return overrides


def _run_monitor(settings: Settings):
    """Run the pipeline once. Returns (result, None) on success, (None, exit_code) on failure."""
    monitor = ThreatMonitor(settings)
    try:
        return monitor.run_once(), None
    except KeyboardInterrupt:
        logger.warning("Interrupted by user")
        return None, 130
    except Exception:  # noqa: BLE001 — last line of defense
        logger.error("Unexpected error — details in logs/threat_monitor.log")
        logger.debug("Traceback", exc_info=True)
        return None, 1


def run_category(settings: Settings, category: str) -> int:
    """Filter threats by category (level or type) and print them."""
    cat = category.strip().lower()
    result, code = _run_monitor(settings)
    if code is not None:
        return code

    threats = list(result.threats)
    if cat in LEVELS:
        filtered = [t for t in threats if t.risk_level == cat]
        label = f"level '{cat}'"
    elif cat in TYPE:
        filtered = [t for t in threats if t.type == cat]
        label = f"type '{TYPE[cat]}'"
    else:
        logger.warning(
            "Unknown category %r — use one of: %s, %s",
            category, ", ".join(LEVELS), ", ".join(TYPE),
        )
        return 1

    print(f"\n Threats filtered by {label}: {len(filtered)} of {len(threats)}")
    print_threats(filtered)
    return 0 if result.files else 1


def run_level(settings: Settings, level: str) -> int:
    """Filter threats by risk level."""
    level = level.strip().lower()
    if level not in LEVELS:
        logger.warning("Invalid level %r — use one of: %s", level, ", ".join(LEVELS))
        return 1
    return run_category(settings, level)


def run_type(settings: Settings, threat_type: str) -> int:
    """Filter threats by type (ip / vulnerability)."""
    threat_type = threat_type.strip().lower()
    if threat_type not in TYPE:
        logger.warning("Invalid type %r — use one of: %s", threat_type, ", ".join(TYPE.keys()))
        return 1
    return run_category(settings, threat_type)


def run_min_score(settings: Settings, min_score: float) -> int:
    """Show only threats with risk score >= min_score."""
    result, code = _run_monitor(settings)
    if code is not None:
        return code
    filtered = [t for t in result.threats if t.risk_score >= min_score]
    print(f"\n Threats with risk score >= {min_score}: {len(filtered)} of {len(result.threats)}")
    print_threats(filtered)
    return 0 if result.files else 1


def run_blocked(settings: Settings) -> int:
    """Show blocked IPs from the simulation blocklist."""
    blocklist = Blocklist(settings.output_dir / "blocklist.csv")
    entries = blocklist.active()
    if not entries:
        print("No blocked IPs.")
        return 0
    print("\nBlocked IPs (simulation):")
    for entry in entries[:30]:
        print(f"  {entry['ip']} until {entry['expires_at'] or 'indefinitely'} — {entry['reason'][:60]}")
    return 0


def run_live(settings: Settings, interval: Optional[float] = None) -> int:
    """Live tail the Suricata EVE log, or auto-update analysis with --interval."""
    log_path = settings.log_path
    analytics_path = settings.logs_dir / "incidents.log"

    if interval:
        # Auto-update mode: periodically re-run the analysis pipeline
        print(f"\n Live analysis of {log_path} every {interval:.0f}s (Ctrl+C to stop)...")
        monitor = ThreatMonitor(settings)
        try:
            return watch(monitor, interval, on_result=print_summary)
        except KeyboardInterrupt:
            logger.warning("Interrupted by user")
            return 130

    # Manual tail mode (default)
    print(f"\n Live tailing {log_path} (Ctrl+C to stop)...")
    print("  [S] Suricata events   [A] analytics events")
    try:
        tailer = LiveTailer(log_path, analytics_path=analytics_path)
        tailer.start(out=print)
    except KeyboardInterrupt:
        print("\n Stopped live tailing.")
        return 0
    return 0


def run_watch(settings: Settings, interval: Optional[float]) -> int:
    """Watch the log and re-analyze on every change."""
    monitor = ThreatMonitor(settings)
    poll = interval or settings.watch_interval
    try:
        return watch(monitor, poll, on_result=print_summary)
    except KeyboardInterrupt:
        logger.warning("Interrupted by user")
        return 130


def run_once(settings: Settings) -> int:
    """Run analysis once and print summary (default when no mode flag given)."""
    result, code = _run_monitor(settings)
    if code is not None:
        return code
    print_summary(result)
    return 0 if result.files else 1


def _cvss(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a number, got {value!r}") from None
    if not 0.0 <= number <= 10.0:
        raise argparse.ArgumentTypeError("CVSS must be in range 0–10")
    return number


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected an integer, got {value!r}") from None
    if number < 1:
        raise argparse.ArgumentTypeError("value must be at least 1")
    return number


def _positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a number, got {value!r}") from None
    if number <= 0:
        raise argparse.ArgumentTypeError("value must be greater than 0")
    return number


def _configure_console() -> None:
    """Don't crash on characters missing from the console encoding (e.g. cp1251 on Windows)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass


def _stop_on_sigterm() -> None:
    """docker stop and kill send SIGTERM — exit as cleanly as with Ctrl+C."""
    def handler(signum, frame):  # noqa: ARG001
        raise KeyboardInterrupt
    try:
        signal.signal(signal.SIGTERM, handler)
    except (AttributeError, ValueError):
        pass


def _start_bot(settings: Settings):
    from telegram_bot import TelegramBot  # import here: bot only needed with --watch

    bot = TelegramBot.from_settings(settings)
    if bot is None:
        logger.warning("Telegram bot not started: TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID needed in config/.env")
        return None
    bot.start_background()
    logger.debug("Telegram bot started: commands /menu, /level, /type, /analytics, /reports, /image, /rerun, /blocked, /settings, /notify, /help")
    return bot


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="manifest.py",
        description=f"{APP_NAME}: threat data collection (Suricata, VirusTotal, Vulners), analysis, "
                    "risk assessment, response, and report with charts.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    src = parser.add_argument_group("data and report")
    src.add_argument("-l", "--log", type=Path, metavar="PATH", help="Suricata log in EVE JSON format")
    src.add_argument("-o", "--output", type=Path, metavar="DIR", help="directory for report and charts")
    src.add_argument("-f", "--format", dest="report_format", choices=REPORT_FORMATS,
                     help="report format: json, csv or both (both)")
    src.add_argument("-c", "--config", type=Path, metavar="FILE",
                     help="settings file (default: config/config.json)")
    src.add_argument("--env-file", type=Path, metavar="FILE",
                     help="file with API keys (default: config/.env)")

    thresholds = parser.add_argument_group("detection thresholds")
    thresholds.add_argument("--cvss-threshold", type=_cvss, metavar="X",
                            help="minimum CVSS of a dangerous vulnerability, 0–10")
    thresholds.add_argument("--alert-threshold", type=_positive_int, metavar="N",
                            help="number of Suricata alerts from one IP after which the IP is suspicious")
    thresholds.add_argument("--dns-threshold", type=_positive_int, metavar="N",
                            help="number of DNS queries from one IP after which the IP is suspicious")

    net = parser.add_argument_group("sources and notifications")
    net.add_argument("--no-vt", action="store_true", help="do not query VirusTotal")
    net.add_argument("--no-vulners", action="store_true", help="do not query Vulners")
    net.add_argument("--dry-run", action="store_true",
                     help="do not send messages to Telegram (output and log only)")
    net.add_argument("--offline", action="store_true",
                     help="no network requests: logs only, no API and Telegram")

    mode = parser.add_argument_group("run mode")
    mode.add_argument("-w", "--watch", action="store_true",
                      help="watch the log and analyze it on every change")
    mode.add_argument("--interval", type=_positive_float, metavar="SECONDS",
                      help="log check interval in watch mode")
    mode.add_argument("-v", "--verbose", action="count", default=0, help="verbose output (-v)")
    mode.add_argument("-q", "--quiet", action="count", default=0, help="warnings and errors only")
    mode.add_argument("--log-file", type=Path, metavar="PATH",
                      help="write logs to this file (console output is kept)")
    mode.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")

    cat = parser.add_argument_group("category and display")
    cat.add_argument("-m", "--menu", action="store_true",
                     help="enter interactive text menu (independent of other flags)")
    cat.add_argument("-C", "--category", metavar="LEVEL_OR_TYPE",
                     help="filter threats by level (critical/high/medium/low) or type (ip/vulnerability)")
    cat.add_argument("-L", "--level", metavar="LEVEL",
                     help="filter threats by risk level (critical/high/medium/low)")
    cat.add_argument("-T", "--type", metavar="TYPE",
                     help="filter threats by type (ip/vulnerability)")
    cat.add_argument("--min-score", type=float, metavar="X",
                     help="show only threats with risk score >= X")
    cat.add_argument("--from", dest="date_from", metavar="YYYY-MM-DD",
                     help="show events from this date (inclusive)")
    cat.add_argument("--to", dest="date_to", metavar="YYYY-MM-DD",
                     help="show events up to this date (inclusive)")
    cat.add_argument("--blocked", action="store_true",
                     help="show blocked IPs (simulation)")
    cat.add_argument("--live", action="store_true",
                     help="live log tailing mode — separate category, no API calls")
    cat.add_argument("-I", "--image", metavar="PATH",
                     help="display a PNG image in the terminal (kitty/sixel/xdg-open/auto)")
    cat.add_argument("-R", "--view-report", metavar="PATH",
                     help="view a report file's contents in the console")
    cat.add_argument("--list-charts", action="store_true",
                     help="list all generated chart files with paths")
    cat.add_argument("--show-charts", action="store_true",
                     help="display all generated charts in terminal")
    return parser


class ThreatMenu:
    """Interactive text menu with arrow-key navigation for threat monitoring."""

    def __init__(
        self,
        settings,
        out: Callable[[str], None] = print,
        input_fn: Callable[[str], str] = input,
    ) -> None:
        self.settings = settings
        self.out = out
        self.input_fn = input_fn
        self._running = True
        self._selected = 0
        self._img_selected = 0
        self._old_settings = None
        self._last_result: Optional[RunResult] = None
        self._monitor: Optional[ThreatMonitor] = None
        self._auto_log_gen_stop = threading.Event()
        self._auto_log_gen_thread: Optional[threading.Thread] = None
        self._auto_log_gen_monitor: Optional[ThreatMonitor] = None
        self._auto_log_gen_generated: int = 0
        self._auto_log_gen_errors: int = 0
        self._silenced_handlers: list[logging.Handler] = []
        self._swallow_handler: Optional[logging.Handler] = None

    # ---------------------------------------------------------------- main loop
    def run(self) -> int:
        """Run the interactive menu until the user chooses exit.

        The menu is shown immediately — no analysis runs at startup.  Analysis
        is executed lazily when the user picks an option that needs it.
        """
        self._enter_cbreak()
        try:
            # Silence the root logger's console handler while the menu is open so
            # INFO/DEBUG records (e.g. from the background auto log generation
            # thread) don't print on top of the menu. File logging keeps working;
            # only the on-screen console stream is suppressed.
            self._silence_console_logging()
            try:
                # Auto-start log generation when enabled (default ON) so it runs
                # immediately on program launch, not only after the user toggles it.
                if self.settings.auto_log_gen and self._auto_log_gen_thread is None:
                    _saved_enabled, saved_generated = self._load_auto_log_state()
                    self._auto_log_gen_generated = saved_generated
                    if self._auto_log_gen_generated < AUTO_LOG_GEN_LIMIT:
                        self._auto_log_gen_stop.clear()
                        self._auto_log_gen_monitor = ThreatMonitor(
                            self.settings, out=lambda *a, **k: None
                        )
                        self._auto_log_gen_thread = threading.Thread(
                            target=self._auto_log_gen_loop, daemon=True, name="auto-log-gen"
                        )
                        self._auto_log_gen_thread.start()
                        self._save_auto_log_state()
                while self._running:
                    self._print_menu()
                    try:
                        key = self._read_key()
                        if key == "UP":
                            self._selected = (self._selected - 1) % len(_OPTIONS)
                        elif key == "DOWN":
                            self._selected = (self._selected + 1) % len(_OPTIONS)
                        elif key == "ENTER":
                            self._dispatch_selected()
                        elif key == "q":
                            self.stop()
                        else:
                            self._dispatch_shortcut(key)
                    except KeyboardInterrupt:
                        self.out("\n Interrupted — returning to menu.")
                    except EOFError:
                        self.stop()
            finally:
                self._restore_console_logging()
        finally:
            self._leave_cbreak()
        return 0

    def stop(self) -> None:
        self._running = False
        self._auto_log_gen_stop.set()
        self._auto_log_gen_monitor = None
        if self._auto_log_gen_thread is not None:
            self._auto_log_gen_thread.join(timeout=5)
            self._auto_log_gen_thread = None

    # ---------------------------------------------------------------- terminal
    def _enter_cbreak(self) -> None:
        """Put stdin into cbreak mode so arrow keys can be read without Enter."""
        if not sys.stdin.isatty():
            return
        try:
            self._old_settings = termios.tcgetattr(sys.stdin.fileno())
            tty.setcbreak(sys.stdin.fileno())
        except (termios.error, AttributeError):
            self._old_settings = None

    def _leave_cbreak(self) -> None:
        """Restore original terminal settings."""
        if self._old_settings is not None:
            try:
                termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, self._old_settings)
            except (termios.error, AttributeError):
                pass

    # ---------------------------------------------------------------- logging
    def _silence_console_logging(self) -> None:
        """Mute everything that could paint on the terminal while the menu is open.

        Terminal-writing log handlers (the console ``StreamHandler`` wired to
        ``sys.stdout``/``sys.stderr``) are detached from the root logger, so
        INFO/DEBUG records from the background auto log generation thread
        (``Chart saved``, ``[Suricata] ... events``, ...) never print on top of
        the menu. File handlers stay attached — nothing is lost, it just goes to
        the log file instead of the screen. A no-op ``NullHandler`` is attached
        to root as well, so ``WARNING``+ records cannot leak to the terminal
        through ``logging.lastResort`` either.
        """
        root = logging.getLogger()
        terminal_streams = {sys.stdout, sys.stderr}
        for handler in list(root.handlers):
            stream = getattr(handler, "stream", None)
            if (
                getattr(handler, "_threatmon", False)
                and isinstance(handler, logging.StreamHandler)
                and stream in terminal_streams
            ):
                root.removeHandler(handler)
                self._silenced_handlers.append(handler)
        self._swallow_handler = logging.NullHandler()
        root.addHandler(self._swallow_handler)

    def _restore_console_logging(self) -> None:
        """Re-attach the console log handlers silenced by _silence_console_logging."""
        root = logging.getLogger()
        if self._swallow_handler is not None:
            root.removeHandler(self._swallow_handler)
            self._swallow_handler = None
        for handler in self._silenced_handlers:
            if handler not in root.handlers:
                root.addHandler(handler)
        self._silenced_handlers.clear()

    def _read_key(self) -> str:
        """Read one key from stdin in cbreak mode.

        Returns one of: "UP", "DOWN", "ENTER", "Q", or a single character.
        """
        fd = sys.stdin.fileno()
        try:
            ch = sys.stdin.read(1)
        except (OSError, ValueError):
            return ""
        if ch == "\x1b":  # Escape sequence (arrow keys etc.)
            try:
                ch2 = sys.stdin.read(1)
                if ch2 == "[":
                    ch3 = sys.stdin.read(1)
                    if ch3 == "A":
                        return "UP"
                    if ch3 == "B":
                        return "DOWN"
                elif ch2 == "O":
                    ch3 = sys.stdin.read(1)
                    if ch3 == "A":
                        return "UP"
                    if ch3 == "B":
                        return "DOWN"
            except (OSError, ValueError):
                pass
            return "ESC"
        if ch in ("\r", "\n"):
            return "ENTER"
        return ch.lower()

    # ---------------------------------------------------------------- display
    def _clear_screen(self) -> None:
        """Clear the terminal screen so each menu redraw replaces the previous one.

        Uses ANSI escape sequences directly (screen + cursor home + scrollback)
        instead of ``os.system('clear')``, which forks a subprocess and can be
        unreliable when stdin is in cbreak mode.  When stdout is not a TTY
        (e.g. piped output), we push old content off-screen with newlines.
        """
        try:
            sys.stdout.write("\033[2J\033[H\033[3J")
            sys.stdout.flush()
        except Exception:
            # Fallback: push old content off-screen so it doesn't stack visibly.
            try:
                sys.stdout.write("\n" * 80)
                sys.stdout.flush()
            except Exception:
                pass

    def _print_menu(self) -> None:
        """Draw the menu with last analysis summary (if any) and highlighted option."""
        # Clear screen so each redraw replaces the previous menu instead of
        # appending to the terminal (no duplication on navigation).
        self._clear_screen()
        if self._last_result is not None:
            r = self._last_result
            lvl = r.by_level
            self.out(
                f"Events: {r.analysis.total_events} · threats: {len(r.threats)} · "
                f"🔴 {lvl.get('critical', 0)} 🟠 {lvl.get('high', 0)} "
                f"🟡 {lvl.get('medium', 0)} ⚪ {lvl.get('low', 0)}"
            )
            self.out("")

        # Print project logo so it stays visible across menu navigation.
        logo_path = Path(__file__).resolve().parent / "logo.txt"
        try:
            logo = logo_path.read_text(encoding="utf-8").rstrip("\n")
        except OSError:
            logo = " MANIFEST Threat Monitor"
        for line in logo.splitlines():
            self.out(line)
        self.out("")

        self.out("Arrow keys ↑↓ to navigate · Enter to select · q to quit · numbers/letters also work\n")

        # Render sections with colored headers and blank-line separators between groups.
        num_sections = len(_MENU_SECTIONS)
        for s_idx in range(num_sections):
            header, _section_opts = _MENU_SECTIONS[s_idx]
            self.out(f"\n\033[1;36m{header}\033[0m")

            start = _SECTION_STARTS[s_idx]
            end = _SECTION_STARTS[s_idx + 1] if s_idx + 1 < num_sections else len(_OPTIONS)
            for flat_idx in range(start, end):
                shortcut, label, _handler = _OPTIONS[flat_idx]
                if _handler == "_toggle_notifications":
                    state = self._notifications_state()
                    label = label.format(state=state)
                elif _handler == "_toggle_auto_log_gen":
                    state = self._auto_log_state()
                    label = label.format(state=state)
                marker = "▶ " if flat_idx == self._selected else "  "
                highlight = "\033[1;32m" if flat_idx == self._selected else "\033[0m"
                reset = "\033[0m" if flat_idx == self._selected else ""
                self.out(f"{marker}{highlight}{shortcut}. {label}{reset}")

        self.out("")
        self.out("-" * 50)

    def _pause(self, message: str = "Press Enter to return to menu… ") -> None:
        """Wait for a keypress, then return to the menu."""
        self.out("")
        try:
            self.input_fn(message)
        except (KeyboardInterrupt, EOFError):
            pass

    # ---------------------------------------------------------------- dispatch
    def _dispatch_selected(self) -> None:
        shortcut, _label, handler_name = _OPTIONS[self._selected]
        handler = getattr(self, handler_name, None)
        if handler:
            self._clear_screen()
            handler()

    def _dispatch_shortcut(self, key: str) -> None:
        for shortcut, _label, handler_name in _OPTIONS:
            if key == shortcut.lower():
                handler = getattr(self, handler_name, None)
                if handler:
                    self._clear_screen()
                    handler()
                return
        # Unknown key — just redraw
        self.out(f"\n Unknown key: {key!r}")

    def _notifications_state(self) -> str:
        """Returns 'ON' or 'OFF' depending on the notifier's user-enabled flag."""
        notifier = self._notifier()
        if notifier is None:
            # Notifier is lazily initialized on the first analysis run; fall back
            # to the master Telegram setting so the menu shows a real state at
            # startup instead of "n/a".
            return "ON" if self.settings.telegram.enabled else "OFF"
        return "ON" if notifier.notifications_enabled else "OFF"

    def _notifier(self):
        """Returns the Telegram notifier from the monitor, or None."""
        if self._monitor is None:
            return None
        return getattr(self._monitor, "notifier", None)

    def _toggle_notifications(self) -> None:
        """Toggles Telegram notifications on/off and persists the choice."""
        if self._monitor is None:
            self._monitor = ThreatMonitor(self.settings)
        notifier = self._notifier()
        if notifier is None:
            self.out("\n Telegram notifier is not available.")
            self._pause()
            return
        if notifier.notifications_enabled:
            notifier.disable_notifications()
            self.out("\n Telegram notifications: OFF")
        else:
            notifier.enable_notifications()
            self.out("\n Telegram notifications: ON")
        self._pause()

    def _auto_log_state_path(self) -> Path:
        """Path to the auto log generation state file."""
        return self.settings.output_dir / "auto_log_state.json"

    def _auto_log_state(self) -> str:
        """Returns 'ON' or 'OFF' depending on the auto log generation setting."""
        return "ON" if self.settings.auto_log_gen else "OFF"

    def _view_incident_alerts(self) -> None:
        """Show recent incident alerts — same content that would be sent to Telegram.

        Reads notification history entries (type "alert") first; falls back to
        critical/high threats from the last analysis if no history exists.
        """
        notifier = self._notifier()
        if notifier is not None and notifier.history is not None:
            entries = notifier.history.get_recent(20)
            alert_entries = [e for e in entries if e.type == "alert"]
            if alert_entries:
                self.out("\n Incident alerts (from notification history):")
                for entry in alert_entries:
                    status = "✓" if entry.success else "✗"
                    self.out(
                        f"  [{entry.timestamp}] {status} "
                        f"{html_to_text(entry.text)[:200]}"
                    )
                self._pause()
                return

        # Fallback: show critical/high threats from last analysis.
        result = self._last_result
        if result is None:
            result = self._run_analysis()
        if result is None:
            self._pause()
            return

        self._clear_screen()
        important = [t for t in result.threats if t.risk_level in ("critical", "high")]
        if not important:
            self.out("\n No critical or high threats found.")
            self._pause()
            return

        self._clear_screen()
        print_threat_list("Incident alerts (critical/high threats)", important[:15], out=self.out, quiet=self.settings.quiet)
        self._pause()

    # ---------------------------------------------------------------- options
    def _run_analysis(self) -> Optional[RunResult]:
        """Run the full pipeline (creating a ThreatMonitor if needed) and return the result."""
        if self._monitor is None:
            self._monitor = ThreatMonitor(self.settings)
        self._monitor.reset_offset()  # Always read Suricata log from the beginning
        try:
            return self._monitor.run_once()
        except Exception:  # noqa: BLE001 — menu must not crash on analysis error
            logger.exception("Analysis failed")
            self.out(" Analysis failed — see logs for details.")
            return None

    def _view_by_level(self) -> None:
        """View threats by risk level: select Critical / High / Medium / Low / All via arrow keys."""
        result = self._run_analysis()
        if result is None:
            self._pause()
            return

        level_opts = [
            ("critical", "Critical"),
            ("high", "High"),
            ("medium", "Medium"),
            ("low", "Low"),
            ("all", "All"),
        ]
        selected = 0
        while self._running:
            self._clear_screen()
            self.out("Threats by risk level  (↑↓ navigate · Enter to select · q to return)")
            self.out("=" * 58)
            for i, (_key, label) in enumerate(level_opts):
                marker = "▶ " if i == selected else "  "
                hl = "\033[1;32m" if i == selected else "\033[0m"
                rs = "\033[0m" if i == selected else ""
                self.out(f"{marker}{hl}{i+1}. {label}{rs}")
            self.out("=" * 58)

            try:
                key = self._read_key()
            except KeyboardInterrupt:
                return
            if key == "UP":
                selected = (selected - 1) % len(level_opts)
            elif key == "DOWN":
                selected = (selected + 1) % len(level_opts)
            elif key == "ENTER":
                lvl_key, _ = level_opts[selected]
                if lvl_key == "all":
                    filtered = result.threats
                    title = "All threats"
                else:
                    filtered = [t for t in result.threats if t.risk_level == lvl_key]
                    title = f"Threats: {lvl_key.upper()}"
                self._clear_screen()
                print_threat_list(title, filtered, out=self.out, quiet=self.settings.quiet)
                self.out(" Press any key to return to menu…")
                try:
                    self._read_key()
                except KeyboardInterrupt:
                    pass
                return
            elif key == "q":
                return

    def _view_by_type(self) -> None:
        """View threats by type: select IP / Vulnerability / All via arrow keys."""
        result = self._run_analysis()
        if result is None:
            self._pause()
            return

        type_opts = [
            ("ip", "IP"),
            ("vulnerability", "Vulnerability"),
            ("all", "All"),
        ]
        selected = 0
        while self._running:
            self._clear_screen()
            self.out("Threats by type  (↑↓ navigate · Enter to select · q to return)")
            self.out("=" * 58)
            for i, (_key, label) in enumerate(type_opts):
                marker = "▶ " if i == selected else "  "
                hl = "\033[1;32m" if i == selected else "\033[0m"
                rs = "\033[0m" if i == selected else ""
                self.out(f"{marker}{hl}{i+1}. {label}{rs}")
            self.out("=" * 58)

            try:
                key = self._read_key()
            except KeyboardInterrupt:
                return
            if key == "UP":
                selected = (selected - 1) % len(type_opts)
            elif key == "DOWN":
                selected = (selected + 1) % len(type_opts)
            elif key == "ENTER":
                ttype_key, _ = type_opts[selected]
                if ttype_key == "all":
                    filtered = result.threats
                    title = "All threats"
                else:
                    filtered = [t for t in result.threats if t.type == ttype_key]
                    title = f"Threats: {TYPE.get(ttype_key, ttype_key).upper()}"
                self._clear_screen()
                print_threat_list(title, filtered, out=self.out, quiet=self.settings.quiet)
                self.out(" Press any key to return to menu…")
                try:
                    self._read_key()
                except KeyboardInterrupt:
                    pass
                return
            elif key == "q":
                return

    def _search_threats(self) -> None:
        """Search threats by IP address or CVE indicator."""
        result = self._run_analysis()
        if result is None:
            self._pause()
            return

        self._clear_screen()
        # Leave cbreak mode to allow normal line input for the search term.
        # The menu runs in cbreak mode (for arrow keys), which breaks input().
        self._leave_cbreak()
        try:
            term = self._prompt("Enter IP address or CVE to search: ").strip()
        finally:
            self._enter_cbreak()

        if not term:
            self._pause()
            return

        term_lower = term.lower()
        filtered = [t for t in result.threats if term_lower in t.indicator.lower()]

        print_threat_list(f"Search results for '{term}'", filtered, out=self.out, quiet=self.settings.quiet)
        self.out(" Press any key to return to menu…")
        try:
            self._read_key()
        except KeyboardInterrupt:
            pass

    def _view_analytics(self) -> None:
        """Analytics submenu: live logs and all available log files."""
        logs_dir = Path(self.settings.logs_dir)
        analytics_opts: list[tuple[str, str, str]] = [
            ("1", "View live logs (Suricata EVE + incidents)", "_view_live_logs"),
            ("2", "View incidents.log", "_view_incidents_log"),
            ("3", "View threat_monitor.log", "_view_threat_monitor_log"),
            ("4", "View threat_monitor.log.1 (rotated)", "_view_rotated_log"),
            ("b", "Back to main menu", None),
        ]
        selected = 0
        while self._running:
            self._clear_screen()
            self.out("=== Analytics ===")
            for idx, (shortcut, label, _handler) in enumerate(analytics_opts):
                marker = "▶ " if idx == selected else "  "
                highlight = "\033[1;32m" if idx == selected else "\033[0m"
                reset = "\033[0m" if idx == selected else ""
                self.out(f"{marker}{highlight}{shortcut}. {label}{reset}")
            self.out("")
            self.out("Arrow keys ↑↓ to navigate · Enter to select · q to go back")

            try:
                key = self._read_key()
            except KeyboardInterrupt:
                return
            if key == "UP":
                selected = (selected - 1) % len(analytics_opts)
            elif key == "DOWN":
                selected = (selected + 1) % len(analytics_opts)
            elif key == "ENTER":
                shortcut, _label, handler_name = analytics_opts[selected]
                if shortcut == "b":
                    return
                if handler_name:
                    handler = getattr(self, handler_name, None)
                    if handler:
                        handler()
                        self.out("")
                        self.out(" Press any key to return to analytics…")
                        try:
                            self._read_key()
                        except KeyboardInterrupt:
                            pass
            elif key == "q":
                return

    def _view_incidents_log(self) -> None:
        """View the incidents log (separated incident log)."""
        self._view_log_file(Path(self.settings.logs_dir) / "incidents.log", "incidents.log")

    def _view_threat_monitor_log(self) -> None:
        """View the program log."""
        self._view_log_file(Path(self.settings.logs_dir) / "threat_monitor.log", "threat_monitor.log")

    def _view_rotated_log(self) -> None:
        """View the rotated program log."""
        self._view_log_file(Path(self.settings.logs_dir) / "threat_monitor.log.1", "threat_monitor.log.1")

    def _view_log_file(self, path: Path, label: str) -> None:
        """View the contents of a log file in the console."""
        if not path.exists():
            self.out(f"\n Log file not found: {path}")
            self._pause()
            return

        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            self.out(f"\n Error reading {path}: {exc}")
            self._pause()
            return

        if not lines:
            self.out(f"\n {label} is empty.")
            self._pause()
            return

        # Show tail for large files to avoid flooding the console.
        max_lines = 200
        if len(lines) > max_lines:
            self.out(f"\n === {label} (showing last {max_lines} of {len(lines)} lines) ===")
            self.out("\n".join(lines[-max_lines:]))
        else:
            self.out(f"\n === {label} ({len(lines)} lines) ===")
            self.out("\n".join(lines))

        self.out("=== End ===")
        self._pause()

    def _view_live_logs(self) -> None:
        self.out(f"\n Tailing {self.settings.log_path} (q or Ctrl+C to return to menu)...")
        self.out("  [S] Suricata events   [A] analytics events\n")
        try:
            tailer = LiveTailer(
                self.settings.log_path,
                interval=1.0,
                analytics_path=self.settings.logs_dir / "incidents.log",
            )
            tailer.start(out=self.out)
        except KeyboardInterrupt:
            self.out("\n Returned to menu.")
        self._pause()

    def _view_reports(self) -> None:
        out_dir = Path(self.settings.output_dir)
        expected = [
            ("threat_report.json", "JSON report"),
            ("threat_report.csv", "CSV report"),
            ("threat_report.html", "HTML report"),
            ("threats_chart.png", "Threats chart (PNG)"),
            ("risk_levels.png", "Risk levels chart (PNG)"),
            ("blocklist.csv", "Blocked IPs list"),
        ]

        while True:
            found = []
            for i, (name, label) in enumerate(expected, 1):
                path = out_dir / name
                if path.exists():
                    found.append((i, name, label, path))

            self._clear_screen()
            line = "=" * 100
            self.out("")
            self.out(line)
            self.out(f" Reports and charts in {out_dir} · {len(found)} files")
            self.out(line)

            if not found:
                self.out(" No report files found yet. Run analysis first (option 8).")
                self.out("")
                self.out(line)
                self._pause()
                return

            for i, _, label, path in found:
                self.out(f"  {i}. {label}: {path}")

            self.out("")
            self.out(line)
            self.out(" Enter a number to view a report's contents, or press Enter to return.")

            # The menu runs in cbreak mode (for arrow keys), which breaks input().
            self._leave_cbreak()
            try:
                choice = self._prompt("Select report: ").strip()
            finally:
                self._enter_cbreak()

            if not choice:
                return

            try:
                idx = int(choice) - 1
                if 0 <= idx < len(found):
                    _, _name, _label, path = found[idx]
                    self._view_report_file(path)
                else:
                    self.out(" Invalid selection.")
            except ValueError:
                self.out(" Invalid selection.")

    def _view_report_file(self, path: Path) -> None:
        """View the contents of a report file in the console."""
        if not path.exists():
            self.out(f"\n File not found: {path}")
            self._pause()
            return

        # Skip binary files (PNG images) — they can't be displayed as text.
        if path.suffix.lower() == ".png":
            self.out(f"\n Cannot view binary file in console: {path.name}")
            self._pause()
            return

        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            self.out(f"\n Error reading {path}: {exc}")
            self._pause()
            return

        self.out(f"\n === {path.name} ===")
        self.out(content)
        if not content.endswith("\n"):
            self.out("")
        self.out("=== End ===")
        self._pause()

    def _view_image(self) -> None:
        out_dir = Path(self.settings.output_dir)
        charts = list_charts(out_dir)
        if not charts:
            self.out("\n No charts found. Run analysis first (option 6).")
            self._pause()
            return
        # Clamp selection to valid range in case charts were added/removed.
        self._img_selected = min(self._img_selected, len(charts) - 1)

        while self._running:
            self._clear_screen()
            line = "=" * 100
            self.out("")
            self.out(line)
            self.out(f" Available charts · {len(charts)} files")
            self.out(line)
            for i, path in enumerate(charts):
                marker = "▶ " if i == self._img_selected else "  "
                highlight = "\033[1;32m" if i == self._img_selected else "\033[0m"
                reset = "\033[0m" if i == self._img_selected else ""
                exists = "✓" if path.exists() else "✗"
                self.out(f"{marker}{highlight}{i+1}. {path.name} {exists}{reset}")
            self.out("")
            self.out(line)
            self.out(" Arrow keys ↑↓ to navigate · Enter to display · q to cancel")

            try:
                key = self._read_key()
            except KeyboardInterrupt:
                return
            if key == "UP":
                self._img_selected = (self._img_selected - 1) % len(charts)
            elif key == "DOWN":
                self._img_selected = (self._img_selected + 1) % len(charts)
            elif key == "ENTER":
                self._display_chart(charts[self._img_selected])
            elif key == "q":
                return
            else:
                # Number shortcut
                try:
                    idx = int(key) - 1
                    if 0 <= idx < len(charts):
                        self._img_selected = idx
                        self._display_chart(charts[idx])
                except ValueError:
                    pass
        self._pause()

    def _display_chart(self, path: Path) -> None:
        if not path.exists():
            self.out(f"\n Chart not found: {path}")
            return
        self.out(f"\n Displaying {path.name}…")
        display_image(path)

    def _rerun_analysis(self) -> None:
        self.out("\n Re-running full analysis…")
        result = self._run_analysis()
        self._clear_screen()
        if result is not None:
            print_summary(result, out=self.out, quiet=self.settings.quiet)
        self._pause()

    def _view_blocked(self) -> None:
        """Show blocked IPs from the simulation blocklist."""
        blocklist = Blocklist(self.settings.output_dir / "blocklist.csv")
        entries = blocklist.active()
        if not entries:
            self.out("\n No blocked IPs.")
            self._pause()
            return
        self._clear_screen()
        line = "=" * 100
        self.out("")
        self.out(line)
        self.out(f" Blocked IPs (simulation) · {len(entries)} entries")
        self.out(line)
        for entry in entries[:30]:
            self.out(f"  {entry['ip']} until {entry['expires_at'] or 'indefinitely'} — {entry['reason'][:60]}")
        self.out("")
        self.out(line)
        self._pause()

    def _clear_auto_reports(self) -> None:
        """Delete all auto-generated report files, charts, images, cache, and logs."""
        out_dir = Path(self.settings.output_dir)
        logs_dir = Path(self.settings.logs_dir)
        targets: list[Path] = [
            out_dir / "charts",
            out_dir / "events",
            out_dir / "cache",
            out_dir / "threat_report.json",
            out_dir / "threat_report.csv",
            out_dir / "threat_report.html",
            out_dir / "blocklist.csv",
            out_dir / "auto_log_state.json",
            out_dir / "notification_history.json",
            out_dir / "notification_state.json",
            # Rotated logs are safe to remove; active .log files are truncated below.
            *logs_dir.glob("*.log.*"),
        ]
        targets.extend(out_dir.glob("*.png"))

        # Truncate actively-open log files instead of deleting them —
        # RotatingFileHandler holds them open; unlinking would make logging
        # silently continue into a deleted inode. Opening in 'w' mode truncates
        # to 0 bytes and the handler resumes appending from position 0.
        # Catch every *.log file in the logs dir, not just two hard-coded names,
        # plus the Suricata input log (settings.log_path) if it lives elsewhere.
        active_logs: list[Path] = list(logs_dir.glob("*.log"))
        log_path = Path(self.settings.log_path)
        if log_path.exists() and log_path not in active_logs:
            active_logs.append(log_path)

        # The menu runs in cbreak mode (for arrow keys), which breaks input().
        self._leave_cbreak()
        try:
            confirm = self._prompt(
                "Delete all auto-generated reports, charts, images, cache, and logs? (y/N): "
            )
        finally:
            self._enter_cbreak()

        if confirm.lower() != "y":
            self.out(" Cancelled.")
            self._pause()
            return

        deleted = 0
        errors = 0
        for target in targets:
            try:
                if target.is_dir():
                    shutil.rmtree(target)
                    deleted += 1
                elif target.exists():
                    target.unlink()
                    deleted += 1
            except OSError as exc:
                errors += 1
                logger.warning("Could not delete %s: %s", target, exc)

        for log_file in active_logs:
            try:
                if log_file.exists():
                    with open(log_file, "w", encoding="utf-8"):
                        pass  # truncate to 0 bytes
                    deleted += 1
            except OSError as exc:
                errors += 1
                logger.warning("Could not truncate %s: %s", log_file, exc)

        msg = f"\n Cleared {deleted} auto-report item(s) (reports, charts, images, cache, logs)"
        if errors:
            msg += f", {errors} failed"
        self.out(msg)
        self._pause()

    # ---------------------------------------------------------------- state helpers
    def _load_auto_log_state(self) -> tuple[bool, int]:
        """Loads persisted auto log generation state.

        Returns ``(enabled, generated)`` from ``auto_log_state.json`` with safe
        defaults ``(False, 0)`` when the file is missing or invalid.
        """
        path = self._auto_log_state_path()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return False, 0
        if not isinstance(data, dict):
            return False, 0
        try:
            enabled = bool(data.get("enabled", False))
            generated = int(data.get("generated", 0) or 0)
        except (TypeError, ValueError):
            return False, 0
        return enabled, max(0, generated)

    def _save_auto_log_state(self) -> None:
        """Persists auto log generation state (enabled flag + total generated count).

        The ``enabled`` value always matches ``settings.auto_log_gen`` — there is
        no inversion, so the menu label and the persisted state stay consistent.
        """
        path = self._auto_log_state_path()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                json.dumps(
                    {
                        "enabled": bool(self.settings.auto_log_gen),
                        "generated": int(self._auto_log_gen_generated),
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
        except OSError:
            logger.debug("Could not save auto log state to %s", path)

    # ---------------------------------------------------------------- toggle
    def _toggle_auto_log_gen(self) -> None:
        """Toggle automatic Suricata log generation on/off.

        The menu is the single source of control: OFF stops generation immediately,
        ON starts it (if the 1000-log limit is not yet reached). The persisted
        state always matches the in-memory flag — no inversion, no silent desync.
        """
        _saved_enabled, saved_generated = self._load_auto_log_state()
        self._auto_log_gen_generated = saved_generated

        if self.settings.auto_log_gen:
            # -------------------- OFF --------------------
            self.settings.auto_log_gen = False
            self._auto_log_gen_stop.set()
            self._auto_log_gen_monitor = None
            if self._auto_log_gen_thread is not None:
                self._auto_log_gen_thread.join(timeout=5)
                self._auto_log_gen_thread = None
            self._save_auto_log_state()
            state = "OFF"
        else:
            # -------------------- ON --------------------
            if self._auto_log_gen_generated >= AUTO_LOG_GEN_LIMIT:
                self.out(
                    f"\n Auto log generation: limit of {AUTO_LOG_GEN_LIMIT} logs "
                    f"already reached — generation stopped."
                )
                self._pause()
                return
            if (
                self._auto_log_gen_thread is not None
                and self._auto_log_gen_thread.is_alive()
            ):
                # Generation is already running — align memory with reality and
                # do not start a second thread (no duplicate timers / alerts).
                self.settings.auto_log_gen = True
                self._save_auto_log_state()
                self.out("\n Auto log generation is already running.")
                self._pause()
                return
            self.settings.auto_log_gen = True
            self._auto_log_gen_stop.clear()
            self._auto_log_gen_monitor = ThreatMonitor(
                self.settings, out=lambda *a, **k: None
            )
            self._auto_log_gen_thread = threading.Thread(
                target=self._auto_log_gen_loop, daemon=False, name="auto-log-gen"
            )
            self._auto_log_gen_thread.start()
            self._save_auto_log_state()
            state = "ON"
        self.out(
            f"\n Auto log generation: {state} "
            f"({self._auto_log_gen_generated} of {AUTO_LOG_GEN_LIMIT} logs)"
        )
        self._pause()

    def _auto_log_gen_loop(self) -> None:
        """Background thread: generates ``AUTO_LOG_GEN_BATCH`` alerts every tick
        (default 1 minute) until ``AUTO_LOG_GEN_LIMIT`` is reached or switched OFF.
        Stops after ``AUTO_LOG_GEN_MAX_ERRORS`` consecutive failures."""
        interval = float(self.settings.auto_log_gen_interval or AUTO_LOG_GEN_BATCH)
        if interval <= 0:
            interval = float(AUTO_LOG_GEN_BATCH)
        consecutive_errors = 0
        while not self._auto_log_gen_stop.is_set():
            if self._auto_log_gen_stop.wait(timeout=interval):
                break
            if self._auto_log_gen_stop.is_set():
                break
            try:
                remaining = AUTO_LOG_GEN_LIMIT - self._auto_log_gen_generated
                if remaining <= 0:
                    # Limit reached — stop generation for good.
                    self.settings.auto_log_gen = False
                    self._save_auto_log_state()
                    logger.info(
                        "Auto log generation: limit of %d logs reached — stopped",
                        AUTO_LOG_GEN_LIMIT,
                    )
                    break
                batch = min(AUTO_LOG_GEN_BATCH, remaining)
                try:
                    created = self._generate_log_events(count=batch)
                except Exception as exc:  # noqa: BLE001 — keep background thread alive
                    logger.error("Auto log generation error: %s", exc)
                    created = 0
                if created:
                    consecutive_errors = 0
                    self._auto_log_gen_errors = 0
                    self._auto_log_gen_generated += created
                    self._save_auto_log_state()
                else:
                    consecutive_errors += 1
                    self._auto_log_gen_errors += 1
                    logger.warning(
                        "Auto log generation: %d consecutive error(s)", consecutive_errors
                    )
                    if consecutive_errors >= AUTO_LOG_GEN_MAX_ERRORS:
                        self.settings.auto_log_gen = False
                        self._save_auto_log_state()
                        logger.error(
                            "Auto log generation: stopped after %d consecutive errors",
                            consecutive_errors,
                        )
                        break
                # Analyse the log so new events are reflected in reports/incidents.
                try:
                    if self._auto_log_gen_monitor is not None:
                        self._auto_log_gen_monitor.run_once()
                except Exception as exc:  # noqa: BLE001 — keep background thread alive
                    logger.error("Auto log analysis error: %s", exc)
                if self._auto_log_gen_generated >= AUTO_LOG_GEN_LIMIT:
                    self.settings.auto_log_gen = False
                    self._save_auto_log_state()
                    logger.info(
                        "Auto log generation: limit of %d logs reached — stopped",
                        AUTO_LOG_GEN_LIMIT,
                    )
                    break
            except Exception as exc:  # noqa: BLE001 — keep background thread alive
                consecutive_errors += 1
                self._auto_log_gen_errors += 1
                logger.error("Auto log generation error: %s", exc)
                if consecutive_errors >= AUTO_LOG_GEN_MAX_ERRORS:
                    self.settings.auto_log_gen = False
                    self._save_auto_log_state()
                    logger.error(
                        "Auto log generation: stopped after %d consecutive errors",
                        consecutive_errors,
                    )
                    break
        logger.debug(
            "Auto log generation thread stopped (%d of %d logs generated, %d errors)",
            self._auto_log_gen_generated,
            AUTO_LOG_GEN_LIMIT,
            self._auto_log_gen_errors,
        )

    def _generate_log_events(self, count: int = 1) -> int:
        """Generate ``count`` Suricata EVE alert events via the generator script.

        Calls ``tools/generate_suricata_logs.py --single`` once per alert
        (each call appends exactly one alert event to the log file). Honors the
        stop event between alerts. Returns the number of events actually created.
        """
        import subprocess

        script = Path(__file__).resolve().parent / "tools" / "generate_suricata_logs.py"
        log_path = Path(self.settings.log_path)
        created = 0
        for _ in range(count):
            if self._auto_log_gen_stop.is_set():
                break
            try:
                result = subprocess.run(
                    [sys.executable, str(script), "--single", "--log", str(log_path)],
                    capture_output=True,
                    text=True,
                )
                if result.returncode == 0:
                    created += 1
                    logger.debug("Generated 1 Suricata EVE alert -> %s", log_path)
                else:
                    logger.error(
                        "Log generator script failed (exit %s): %s",
                        result.returncode,
                        (result.stderr or result.stdout or "").strip()[:500],
                    )
            except OSError as exc:
                logger.error("Failed to start log generator script: %s", exc)
        return created

    def _show_help(self) -> None:
        # Print project logo
        logo_path = Path(__file__).resolve().parent / "logo.txt"
        try:
            logo = logo_path.read_text(encoding="utf-8").rstrip("\n")
        except OSError:
            logo = " MANIFEST Threat Monitor — menu help"
        for line in logo.splitlines():
            self.out(line)
        self.out("")
        border = "=" * 100
        self.out(border)
        self.out(" MANIFEST Threat Monitor — menu help")
        self.out(border)
        self.out("   ↑ / ↓   Move highlight up / down")
        self.out("   Enter   Select the highlighted option")
        self.out("   q       Quit the menu (from any option)")
        self.out("")
        self.out(" Options:")
        self.out("   1  View threats by risk level   — select Critical / High / Medium / Low / All via arrows")
        self.out("   2  View threats by type         — select IP / Vulnerability / All via arrows")
        self.out("   3  Analytics                  — live logs + all log files (incidents, program, rotated)")
        self.out("   4  Search threats by IP / CVE   — filter threats by indicator (IP address or CVE)")
        self.out("   5  Incident alerts              — view generated incident alerts")
        self.out("   6  View reports and charts      — list generated report files")
        self.out("   7  Display image in terminal    — show a PNG chart (kitty/sixel/open)")
        self.out("   8  Re-run full analysis         — run the pipeline again")
        self.out("   9  Telegram notifications       — toggle on / off (persisted)")
        self.out("   10 Blocked IPs (simulation)     — show blocked IPs from blocklist.csv")
        self.out("   11 Clear auto-reports and charts — delete generated reports, images, cache")
        self.out("   12 Auto log generation          — auto-generate Suricata logs on/off")
        self.out("   h  Help                         — show this help screen")
        self.out("   q  Exit                         — leave the menu")
        self.out("")
        self.out(" CLI flags (run from shell):")
        self.out("   --log/-l PATH      Suricata log in EVE JSON format")
        self.out("   --output/-o DIR    Directory for report and charts")
        self.out("   --format/-f FMT    Report format: json, csv or both")
        self.out("   --config/-c FILE   Settings file (default: config/config.json)")
        self.out("   --env-file FILE    File with API keys (default: config/.env)")
        self.out("")
        self.out("   --cvss-threshold X Minimum CVSS of dangerous vulnerability (0–10)")
        self.out("   --alert-threshold N Alerts per IP threshold")
        self.out("   --dns-threshold N  DNS queries per IP threshold")
        self.out("")
        self.out("   --no-vt            Do not query VirusTotal")
        self.out("   --no-vulners       Do not query Vulners")
        self.out("   --dry-run          Do not send messages to Telegram")
        self.out("   --offline          No network requests: logs only")
        self.out("")
        self.out("   --watch/-w         Watch the log and re-analyze on change")
        self.out("   --interval SECONDS Log check interval in watch mode")
        self.out("   --verbose/-v       Verbose output")
        self.out("   --quiet/-q         Concise output (numbers and errors only)")
        self.out("   --version          Show version")
        self.out("")
        self.out("   --menu/-m          Start this interactive menu")
        self.out("   --category <X>     Filter threats by level or type")
        self.out("   --level <X>        Filter threats by risk level")
        self.out("   --type <X>         Filter threats by type (ip/vulnerability)")
        self.out("   --min-score <X>    Show only threats with risk score >= X")
        self.out("   --from YYYY-MM-DD  Show events from this date (inclusive)")
        self.out("   --to YYYY-MM-DD    Show events up to this date (inclusive)")
        self.out("   --blocked          Show blocked IPs (simulation)")
        self.out("   --live             Live tail Suricata EVE log (q / Ctrl+C to stop)")
        self.out("   --image/-I PATH    Display a PNG image in the terminal")
        self.out("")
        self.out(border)
        self._pause()

    def _exit(self) -> None:
        self.stop()

    def _prompt(self, text: str) -> str:
        return self.input_fn(text).strip()


def main(argv: Optional[List[str]] = None) -> int:
    _configure_console()
    args = build_parser().parse_args(argv)
    settings = load_settings(args.config, args.env_file, overrides_from_args(args))
    setup_logging(settings.logs_dir, log_file=args.log_file, verbosity=args.verbose - args.quiet,
                  secrets=settings.secrets.values())
    startup_errors = check_startup(settings)
    if startup_errors:
        for err in startup_errors:
            logger.error(err)
        print("Startup errors:")
        for err in startup_errors:
            print(f"  ✗ {err}")
        return 2
    # Banner/logo is rendered by ThreatMenu._print_menu() when the menu opens.
    for warning in settings.warnings:
        logger.warning(warning)

    # Default: no command-line arguments — open interactive menu
    if (argv is None and len(sys.argv) <= 1) or (argv is not None and not argv):
        bot = _start_bot(settings)
        try:
            return ThreatMenu(settings).run()
        finally:
            if bot is not None:
                bot.stop()

    # Start Telegram bot in background for all CLI modes
    bot = _start_bot(settings)
    try:
        # Independent modes — each runs and exits; none requires the others.
        if args.menu:
            return ThreatMenu(settings).run()
        if args.live:
            return run_live(settings, args.interval)
        if args.image:
            display_image(Path(args.image))
            return 0
        if args.view_report:
            path = Path(args.view_report).expanduser().resolve()
            # Restrict to output and logs directories — avoid reading arbitrary files.
            allowed = [Path(settings.output_dir).resolve(), Path(settings.logs_dir).resolve()]
            if not any(path == d or d in path.parents for d in allowed):
                print(f"Access denied: {path} is outside output and logs directories")
                return 1
            if not path.exists():
                print(f"File not found: {path}")
                return 1
            if path.suffix.lower() == ".png":
                print("Cannot view binary file in console.")
                return 1
            try:
                print(path.read_text(encoding="utf-8", errors="replace"))
            except OSError as exc:
                print(f"Error reading {path}: {exc}")
                return 1
            return 0
        if args.list_charts:
            for chart in list_charts(settings.output_dir):
                print(chart)
            return 0
        if args.show_charts:
            display_charts(settings.output_dir)
            return 0
        if args.category:
            return run_category(settings, args.category)
        if args.level:
            return run_level(settings, args.level)
        if args.type:
            return run_type(settings, args.type)
        if args.min_score is not None:
            return run_min_score(settings, args.min_score)
        if args.blocked:
            return run_blocked(settings)

        if args.watch:
            _stop_on_sigterm()
            return run_watch(settings, args.interval)

        # No specific mode matched — run analysis once (old default behavior)
        return run_once(settings)
    finally:
        if bot is not None:
            bot.stop()


if __name__ == "__main__":
    sys.exit(main())