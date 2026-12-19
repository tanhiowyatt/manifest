"""Interactive text menu for the MANIFEST Threat Monitor.

Provides a standalone, number-driven menu that lets the user view threats by
risk level, by type, tail live logs, view reports/charts, display images, or
re-run the full analysis.  Independent of CLI flags — can be invoked via
``--menu`` on ``threat_monitor.py`` or programmatically.

Navigation uses the arrow keys (up/down) to move the highlight, Enter to
select, and ``q`` to quit.  Each option can also be chosen by its number or
letter shortcut.
"""

from __future__ import annotations

import logging
import shutil
import sys
import termios
import tty
from pathlib import Path
from typing import Callable, Optional

from . import APP_NAME, __version__
from .console import print_summary, print_threats
from .image_display import display_image, list_charts
from .live_tail import LiveTailer
from .models import TYPE
from .notify import TelegramNotifier
from .pipeline import RunResult, ThreatMonitor
from .response import Blocklist

logger = logging.getLogger(__name__)


# Menu sections: (header, [(shortcut, label, handler_name), ...])
# Section headers are rendered but not selectable.
_MENU_SECTIONS: list[tuple[str, list[tuple[str, str, str]]]] = [
    ("VIEW THREATS", [
        ("1", "View threats by risk level", "_view_by_level"),
        ("2", "View threats by type", "_view_by_type"),
        ("3", "Analytics", "_view_analytics"),
    ]),
    ("REPORTS", [
        ("4", "View reports and charts", "_view_reports"),
        ("5", "Display image in terminal", "_view_image"),
    ]),
    ("ACTIONS", [
        ("6", "Re-run full analysis", "_rerun_analysis"),
        ("7", "Telegram notifications: {state}", "_toggle_notifications"),
        ("8", "Blocked IPs (simulation)", "_view_blocked"),
        ("9", "Clear auto-reports and charts", "_clear_auto_reports"),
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

_NOTIFY_IDX = 6  # index of the notifications toggle option in _OPTIONS


class ThreatMenu:
    """Interactive text menu with arrow-key navigation for threat monitoring."""

    def __init__(
        self,
        settings,
        monitor: Optional[ThreatMonitor] = None,
        out: Callable[[str], None] = print,
        input_fn: Callable[[str], str] = input,
    ) -> None:
        self.settings = settings
        self.monitor = monitor
        self.out = out
        self.input_fn = input_fn
        self._running = True
        self._selected = 0
        self._img_selected = 0
        self._old_settings = None
        self._last_result: Optional[RunResult] = None
        self._silenced_handlers: list[logging.Handler] = []
        self._swallow_handler: Optional[logging.Handler] = None

    # ---------------------------------------------------------------- main loop
    def run(self) -> int:
        """Run the interactive menu until the user chooses exit.

        On first entry, runs the full analysis once so threat data is available
        for the menu options, and shows the program banner/logo with results.
        """
        self._enter_cbreak()
        try:
            self._silence_console_logging()
            try:
                self._last_result = self._run_analysis()
                if self._last_result is not None:
                    self.out("")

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
                        elif key == "Q":
                            self.stop()
                        else:
                            # Number or letter shortcut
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

    # ---------------------------------------------------------------- logging
    def _silence_console_logging(self) -> None:
        """Mute terminal-writing log handlers while the menu is open.

        Detaches only the root-logger StreamHandler wired to sys.stdout/sys.stderr,
        keeps file handlers attached (nothing is lost), and adds a no-op
        NullHandler to root so WARNING+ records cannot leak to the terminal
        through logging.lastResort.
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
    def _show_banner(self) -> None:
        """Show the program ASCII-art logo/banner."""
        self.out("\033[2J\033[H", end="")
        self.out("███╗   ███╗ █████╗ ███╗   ██╗██╗███████╗███████╗████████╗")
        self.out("████╗ ████║██╔══██╗████╗  ██║██║██╔════╝██╔════╝╚══██╔══╝")
        self.out("██╔████╔██║███████║██╔██╗ ██║██║██╗  ██║█████╗    ██║    ██║")
        self.out("██║╚██╔╝██║██╔══██║██║╚██╗██║██║██║     ╚════██║   ██║   ")
        self.out("██║ ╚═╝ ██║██║  ██║██║ ╚████║██║██║      ██║   ██║   ██║   ")
        self.out("╚═╝     ╚═╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝     ╚═╝     ╚═╝     ╚═╝")
        self.out("        [ THREAT MONITOR v1.0 · Detection & Response ]\n")

    def _print_menu(self) -> None:
        """Draw the menu with last analysis summary, and highlighted option."""
        if self._last_result is not None:
            r = self._last_result
            lvl = r.by_level
            self.out(
                f"Events: {r.analysis.total_events} · threats: {len(r.threats)} · "
                f"🔴 {lvl.get('critical', 0)} 🟠 {lvl.get('high', 0)} "
                f"🟡 {lvl.get('medium', 0)} ⚪ {lvl.get('low', 0)}"
            )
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
                if flat_idx == _NOTIFY_IDX:
                    state = self._notifications_state()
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
            handler()

    def _dispatch_shortcut(self, key: str) -> None:
        for shortcut, _label, handler_name in _OPTIONS:
            if key == shortcut.lower():
                handler = getattr(self, handler_name, None)
                if handler:
                    handler()
                return
        # Unknown key — just redraw
        self.out(f"\n Unknown key: {key!r}")

    def _notifier(self):
        """Returns the Telegram notifier from the monitor, or builds one from settings.

        A notifier is always available (its ``notifications_enabled`` flag reflects the
        persisted state in ``notification_state.json``), so the notifications menu option
        never shows ``n/a``.
        """
        if self.monitor is not None:
            notifier = getattr(self.monitor, "notifier", None)
            if notifier is not None:
                return notifier
        s = self.settings
        return TelegramNotifier(
            s.secrets.telegram_bot_token,
            s.secrets.telegram_chat_id,
            enabled=s.telegram.enabled,
            timeout=s.telegram.timeout,
            proxy=s.secrets.telegram_proxy,
            max_messages=s.telegram.max_messages,
            min_interval=s.telegram.min_interval,
            history_file=s.output_dir / "notification_history.json",
        )

    def _notifications_state(self) -> str:
        """Returns 'ON' or 'OFF' depending on the notifier's user-enabled flag."""
        notifier = self._notifier()
        return "ON" if notifier.notifications_enabled else "OFF"

    def _toggle_notifications(self) -> None:
        """Toggles Telegram notifications on/off and persists the choice."""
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

    # ---------------------------------------------------------------- options
    def _run_analysis(self) -> Optional[RunResult]:
        """Run the full pipeline (creating a ThreatMonitor if needed) and return the result."""
        if self.monitor is None:
            self.monitor = ThreatMonitor(self.settings)
        self.monitor.reset_offset()  # Always read Suricata log from the beginning
        try:
            return self.monitor.run_once()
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
            self.out("\033[2J\033[H", end="")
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
                self.out(f"\n {title}: {len(filtered)}")
                print_threats(filtered, out=self.out)
                self.out("")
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
            self.out("\033[2J\033[H", end="")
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
                self.out(f"\n {title}: {len(filtered)}")
                print_threats(filtered, out=self.out)
                self.out("")
                self.out(" Press any key to return to menu…")
                try:
                    self._read_key()
                except KeyboardInterrupt:
                    pass
                return
            elif key == "q":
                return

    def _view_analytics(self) -> None:
        """Analytics submenu: live logs and other analytics options."""
        analytics_opts: list[tuple[str, str, str]] = [
            ("1", "View live logs (Suricata EVE + incidents)", "_view_live_logs"),
            ("b", "Back to main menu", None),
        ]
        selected = 0
        while self._running:
            self.out("\033[2J\033[H", end="")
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
        self.out(f"\n Reports and charts in {out_dir}:")
        expected = [
            ("threat_report.json", "JSON report"),
            ("threat_report.csv", "CSV report"),
            ("threat_report.html", "HTML report"),
            ("threats_chart.png", "Threats chart (PNG)"),
            ("risk_levels.png", "Risk levels chart (PNG)"),
            ("source_health.png", "Source health chart (PNG)"),
            ("blocklist.png", "Blocklist chart (PNG)"),
            ("threats_by_type.png", "Threats by type chart (PNG)"),
            ("blocklist.csv", "Blocked IPs list"),
        ]
        found_any = False
        for name, label in expected:
            path = out_dir / name
            if path.exists():
                self.out(f"  ✓ {label}: {path}")
                found_any = True
        if not found_any:
            self.out("  No report files found yet. Run analysis first (option 6).")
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
            self.out("\033[2J\033[H", end="")
            self.out("\n Available charts:")
            for i, path in enumerate(charts):
                marker = "▶ " if i == self._img_selected else "  "
                highlight = "\033[1;32m" if i == self._img_selected else "\033[0m"
                reset = "\033[0m" if i == self._img_selected else ""
                exists = "✓" if path.exists() else "✗"
                self.out(f"{marker}{highlight}{i+1}. {path.name} {exists}{reset}")
            self.out("\n Arrow keys ↑↓ to navigate · Enter to display · q to cancel")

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
        if result is not None:
            print_summary(result, out=self.out)
        self._pause()

    def _view_blocked(self) -> None:
        """Show blocked IPs from the simulation blocklist."""
        blocklist = Blocklist(self.settings.output_dir / "blocklist.csv")
        entries = blocklist.active()
        if not entries:
            self.out("\n No blocked IPs.")
            self._pause()
            return
        self.out("\n Blocked IPs (simulation):")
        for entry in entries[:30]:
            self.out(f"  {entry['ip']} until {entry['expires_at'] or 'indefinitely'} — {entry['reason'][:60]}")
        self._pause()

    def _clear_auto_reports(self) -> None:
        """Delete all auto-generated report files, charts, images, and cache."""
        out_dir = Path(self.settings.output_dir)
        targets: list[Path] = [
            out_dir / "charts",
            out_dir / "events",
            out_dir / "cache",
            out_dir / "threat_report.json",
            out_dir / "threat_report.csv",
            out_dir / "threat_report.html",
            out_dir / "blocklist.csv",
        ]
        targets.extend(out_dir.glob("*.png"))

        confirm = self._prompt("Delete all auto-generated reports, charts, images and cache? (y/N): ")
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

        msg = f"\n Cleared {deleted} auto-report item(s)"
        if errors:
            msg += f", {errors} failed"
        self.out(msg)
        self._pause()

    def _show_help(self) -> None:
        self.out("\n" + "=" * 56)
        self.out(" MANIFEST Threat Monitor — menu help")
        self.out("=" * 56)
        self.out("")
        self.out(" Navigation:")
        self.out("   ↑ / ↓   Move highlight up / down")
        self.out("   Enter   Select the highlighted option")
        self.out("   q       Quit the menu (from any option)")
        self.out("")
        self.out(" Options:")
        self.out("   1  View threats by risk level   — select Critical / High / Medium / Low / All via arrows")
        self.out("   2  View threats by type         — select IP / Vulnerability / All via arrows")
        self.out("   3  Analytics                  — live logs (Suricata EVE + incidents)")
        self.out("   4  View reports and charts      — list generated report files")
        self.out("   5  Display image in terminal    — show a PNG chart (kitty/sixel/open)")
        self.out("   6  Re-run full analysis         — run the pipeline again")
        self.out("   7  Telegram notifications       — toggle on / off (persisted)")
        self.out("   8  Blocked IPs (simulation)     — show blocked IPs from blocklist.csv")
        self.out("   9  Clear auto-reports and charts — delete generated reports, images, cache")
        self.out("   h  Help                         — show this help screen")
        self.out("   q  Exit                         — leave the menu")
        self.out("")
        self.out(" CLI flags (run from shell):")
        self.out("   --menu / -m        Start this interactive menu")
        self.out("   --category <X>     Filter threats by level (critical/high/medium/low)")
        self.out("                      or type (ip/vulnerability)")
        self.out("   --level <X>        Filter threats by risk level")
        self.out("   --type <X>         Filter threats by type (ip/vulnerability)")
        self.out("   --live             Live tail Suricata EVE log (q / Ctrl+C to stop)")
        self.out("   --image <PATH>     Display a PNG image in the terminal")
        self.out("")
        self.out("=" * 56)
        self._pause()

    def _exit(self) -> None:
        self.stop()

    def _prompt(self, text: str) -> str:
        return self.input_fn(text).strip()


def run_menu(settings, monitor: Optional[ThreatMonitor] = None) -> int:
    """Module-level entry point: run the interactive menu."""
    menu = ThreatMenu(settings, monitor)
    return menu.run()
