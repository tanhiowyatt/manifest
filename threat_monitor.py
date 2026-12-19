#!/usr/bin/env python3
"""MANIFEST Threat Monitor — automated threat monitoring and response.

Gets threat data from Suricata logs and VirusTotal / Vulners APIs,
finds suspicious IPs and dangerous vulnerabilities, assesses risk, responds
(simulated IP blocking, Telegram notification, journal) and saves a report
(JSON/CSV/HTML) with charts (PNG).

Run:  python threat_monitor.py --help
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from threatmon import APP_NAME, __version__
from threatmon.config import REPORT_FORMATS, Settings, check_startup, load_settings
from threatmon.console import print_banner, print_summary, print_threats
from threatmon.image_display import display_charts, display_image, list_charts
from threatmon.live_tail import LiveTailer
from threatmon.logging_setup import setup_logging
from threatmon.menu import run_menu
from threatmon.models import LEVELS, TYPE
from threatmon.pipeline import ThreatMonitor
from threatmon.response import Blocklist
from threatmon.watch import watch

logger = logging.getLogger("threat_monitor")

EXAMPLES = """examples:
  python threat_monitor.py                                   # analyze sample logs from config/config.json
  python threat_monitor.py -l /var/log/suricata/eve.json --cvss-threshold 8 --format csv
  python threat_monitor.py --offline                         # logs only: no API and no Telegram
  python threat_monitor.py --dry-run                         # everything except actual Telegram sending
  python threat_monitor.py --watch                           # watch the log (Telegram bot auto-starts if creds in .env)
  python threat_monitor.py --menu                            # interactive text menu (arrow keys)
  python threat_monitor.py --category critical                 # show only critical threats
  python threat_monitor.py --category ip                       # show only IP-type threats
  python threat_monitor.py --level high                        # show only high-risk threats
  python threat_monitor.py --type vulnerability                # show only vulnerability threats
  python threat_monitor.py --live                              # live tail Suricata EVE log
  python threat_monitor.py --image output/threats_chart.png    # display chart in terminal
  python threat_monitor.py --blocked                           # show blocked IPs (simulation)

API keys are set in config/.env (sample — config/.env.example),
other settings — in config/config.json; command-line parameters take precedence."""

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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threat_monitor.py",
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


def overrides_from_args(args: argparse.Namespace) -> Dict[str, Any]:
    """Command-line parameters as {"section.parameter": value}."""
    overrides: Dict[str, Any] = {}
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
    except (AttributeError, ValueError):  # no SIGTERM on the platform or call not from main thread
        pass


def _start_bot(settings: Settings):
    from telegram_bot import TelegramBot  # import here: bot only needed with --bot

    bot = TelegramBot.from_settings(settings)
    if bot is None:
        logger.warning("Telegram bot not started: TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID needed in config/.env")
        return None
    bot.start_background()
    logger.info("Telegram bot started: commands /help, /status, /report, /chart, /risk, /blocked")
    return bot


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


def _run_category(settings: Settings, category: str) -> int:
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
        logger.warning("Unknown category %r — use one of: %s, %s",
                       category, ", ".join(LEVELS), ", ".join(TYPE))
        return 1

    print(f"\n Threats filtered by {label}: {len(filtered)} of {len(threats)}")
    print_threats(filtered, quiet=settings.quiet)
    return 0 if result.files else 1


def _run_level(settings: Settings, level: str) -> int:
    """Filter threats by risk level."""
    level = level.strip().lower()
    if level not in LEVELS:
        logger.warning("Invalid level %r — use one of: %s", level, ", ".join(LEVELS))
        return 1
    return _run_category(settings, level)


def _run_type(settings: Settings, threat_type: str) -> int:
    """Filter threats by type (ip / vulnerability)."""
    threat_type = threat_type.strip().lower()
    if threat_type not in TYPE:
        logger.warning("Invalid type %r — use one of: %s", threat_type, ", ".join(TYPE.keys()))
        return 1
    return _run_category(settings, threat_type)


def _run_min_score(settings: Settings, min_score: float) -> int:
    """Show only threats with risk score >= min_score."""
    result, code = _run_monitor(settings)
    if code is not None:
        return code
    filtered = [t for t in result.threats if t.risk_score >= min_score]
    print(f"\n Threats with risk score >= {min_score}: {len(filtered)} of {len(result.threats)}")
    print_threats(filtered, quiet=settings.quiet)
    return 0 if result.files else 1


def _run_blocked(settings: Settings) -> int:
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


def _run_live(settings: Settings, interval: Optional[float] = None) -> int:
    """Live tail the Suricata EVE log, or auto-update analysis with --interval."""
    log_path = settings.log_path
    analytics_path = settings.logs_dir / "incidents.log"

    if interval:
        # Auto-update mode: periodically re-run the analysis pipeline
        print(f"\n Live analysis of {log_path} every {interval:.0f}s (Ctrl+C to stop)...")
        monitor = ThreatMonitor(settings)
        _stop_on_sigterm()
        return watch(monitor, interval, on_result=print_summary)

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


def _run_menu(settings: Settings) -> int:
    """Enter the interactive text menu."""
    return run_menu(settings)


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
    if not args.quiet:
        print_banner()
    for warning in settings.warnings:
        logger.warning(warning)

    # Default: no command-line arguments — open interactive menu
    if (argv is None and len(sys.argv) <= 1) or (argv is not None and not argv):
        return _run_menu(settings)

    # Independent modes — each runs and exits; none requires the others.
    if args.menu:
        return _run_menu(settings)
    if args.live:
        return _run_live(settings, args.interval)
    if args.image:
        display_image(Path(args.image))
        return 0
    if args.view_report:
        path = Path(args.view_report).expanduser().resolve()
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
        return _run_category(settings, args.category)
    if args.level:
        return _run_level(settings, args.level)
    if args.type:
        return _run_type(settings, args.type)
    if args.min_score is not None:
        return _run_min_score(settings, args.min_score)
    if args.blocked:
        return _run_blocked(settings)

    if args.watch:
        monitor = ThreatMonitor(settings)
        _stop_on_sigterm()
        # Bot starts automatically if TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are set in .env
        bot = _start_bot(settings)
        try:
            return watch(monitor, settings.watch_interval, on_result=print_summary)
        finally:
            if bot is not None:
                bot.stop()

    # No specific mode matched — run analysis once (old default behavior)
    monitor = ThreatMonitor(settings)
    try:
        result = monitor.run_once()
    except KeyboardInterrupt:
        logger.warning("Interrupted by user")
        return 130
    except Exception:  # noqa: BLE001 — last line of defense: report and exit without a traceback on screen
        logger.error("Unexpected error — details in logs/threat_monitor.log")
        logger.debug("Traceback", exc_info=True)
        return 1
    print_summary(result, quiet=settings.quiet)
    return 0 if result.files else 1


if __name__ == "__main__":
    sys.exit(main())
