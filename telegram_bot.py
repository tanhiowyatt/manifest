#!/usr/bin/env python3
"""MANIFEST Telegram bot: professional SOC monitoring assistant.

Commands: /threats, /analytics, /reports, /blocked, /settings, /help, /dashboard.
Every command replies with an HTML-formatted message and an inline keyboard.
Button clicks arrive as callback queries (``category:action[:arg]``) and are
handled with ``answerCallbackQuery`` plus ``editMessageText`` /
``sendPhoto`` / ``sendDocument``.

The bot uses the raw Telegram Bot API (``requests``) — not aiogram — and reads
all statistics from the shared :class:`threatmon.bot_service.BotService` layer so
numbers are never duplicated or faked across handlers.
"""

from __future__ import annotations

import argparse
import html
import json
import logging
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import requests

from threatmon.bot_graphics import (
    make_blocklist_chart,
    make_main_dashboard,
    make_source_analytics_chart,
    make_threat_overview_chart,
)
from threatmon.bot_service import BotService
from threatmon.bot_text_style import (
    format_analytics,
    format_blocked,
    format_dashboard,
    format_help,
    format_reports,
    format_settings,
    format_start,
    format_threats_overview,
    format_threats_list,
)
from threatmon.config import Settings, load_settings
from threatmon.logging_setup import setup_logging
from threatmon.models import LEVELS
from threatmon.notify import TELEGRAM_API, TelegramNotifier
from threatmon.response import LEVEL_EMOJI

logger = logging.getLogger("telegram_bot")

PAGE_SIZE = 8
LEVEL_ORDER = ["critical", "high", "medium", "low"]

# MANIFEST branding image shown with /start and /help.
MANIFEST_IMAGE = Path(__file__).resolve().parent / "manifest.png"

# Callback data whitelist: category -> allowed actions.
# Format: ``category:action[:arg][:page:N]``
CALLBACK_ACTIONS = {
    "nav": {"main", "threats", "analytics", "reports", "blocked", "settings", "dashboard", "back"},
    "threats": {"level", "type"},
    "blocked": {"page", "chart"},
    "reports": {"page"},
    "doc": {"json", "csv", "html", "blocklist"},
    "dashboard": {"send"},
    "analytics": {"send"},
    "settings": {"notify", "level"},
}



class TelegramBot:
    def __init__(
        self,
        notifier: TelegramNotifier,
        output_dir: Path,
        *,
        allowed_chat: str = "",
        poll_timeout: int = 25,
        session: Optional[Any] = None,
    ) -> None:
        self.notifier = notifier
        self.output_dir = Path(output_dir)
        self.allowed_chat = str(allowed_chat or "")
        self.poll_timeout = poll_timeout
        self.session = session if session is not None else requests.Session()
        self.offset: Optional[int] = None
        self.stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._failures = 0
        self.service = BotService(self.output_dir, self.notifier)
        # Per-chat navigation stack of ``(category, action, arg, page)`` screen
        # descriptors. The last element is the current screen; popping it goes
        # back one step when the user taps ``⬅️ Back``.
        self._nav_stack: Dict[str, List[tuple]] = {}
        self.commands: Dict[str, Callable[[str], None]] = {
            "start": self.cmd_start,
            "help": self.cmd_help,
            "threats": self.cmd_threats,
            "analytics": self.cmd_analytics,
            "reports": self.cmd_reports,
            "blocked": self.cmd_blocked,
            "settings": self.cmd_settings,
            "dashboard": self.cmd_dashboard,
        }

    @classmethod
    def from_settings(cls, settings: Settings) -> Optional["TelegramBot"]:
        secrets = settings.secrets
        # Without chat_id the bot would send reports to anyone who finds it — both values are needed.
        if not (secrets.telegram_bot_token and secrets.telegram_chat_id):
            return None
        notifier = TelegramNotifier(
            secrets.telegram_bot_token,
            secrets.telegram_chat_id,
            timeout=settings.telegram.timeout,
            proxy=secrets.telegram_proxy,
            sticky_disable=False,
            history_file=settings.output_dir / "notification_history.json",
        )
        return cls(notifier, settings.output_dir, allowed_chat=secrets.telegram_chat_id)

    # ------------------------------------------------------------- polling
    def get_updates(self) -> List[Dict[str, Any]]:
        url = TELEGRAM_API.format(token=self.notifier.token, method="getUpdates")
        params: Dict[str, Any] = {
            "timeout": self.poll_timeout,
            "allowed_updates": json.dumps(["message", "callback_query"]),
        }
        if self.offset is not None:
            params["offset"] = self.offset
        response = self.session.get(url, params=params, timeout=self.poll_timeout + 10,
                                    proxies=self.notifier.proxies)
        data = response.json()
        if not isinstance(data, dict) or not data.get("ok"):
            raise RuntimeError(str(data.get("description") if isinstance(data, dict) else data)[:150])
        updates = [u for u in data.get("result") or [] if isinstance(u, dict)]
        for update in updates:
            self.offset = max(self.offset or 0, int(update.get("update_id", 0)) + 1)
        return updates

    def handle_update(self, update: Dict[str, Any]) -> Optional[str]:
        message = update.get("message") or {}
        text = str(message.get("text") or "").strip()
        chat_id = str((message.get("chat") or {}).get("id", ""))
        if not chat_id or not text.startswith("/"):
            return None
        if self.allowed_chat and chat_id != self.allowed_chat:
            logger.info("[bot] command from another chat %s ignored", chat_id)
            return None
        command = text.split()[0].split("@")[0].lstrip("/").lower()
        handler = self.commands.get(command)
        if handler is None:
            self._send(chat_id, "Unknown command. List of commands: /help")
            return "unknown"
        handler(chat_id)
        return command

    def set_bot_commands(self) -> None:
        """Register the command list in Telegram (shown in the / menu)."""
        token = getattr(self.notifier, "token", "")
        if not token:
            return
        commands = [
            {"command": "dashboard", "description": "Unified SOC overview"},
            {"command": "threats", "description": "Threats by level and type"},
            {"command": "analytics", "description": "Data-source health"},
            {"command": "reports", "description": "Download reports"},
            {"command": "blocked", "description": "Blocked IPs (simulation)"},
            {"command": "settings", "description": "Notification settings"},
            {"command": "help", "description": "Help"},
        ]
        url = TELEGRAM_API.format(token=token, method="setMyCommands")
        try:
            self.session.post(url, json={"commands": commands}, timeout=self.notifier.timeout,
                              proxies=self.notifier.proxies)
            logger.debug("[bot] commands registered in Telegram menu")
        except Exception:  # noqa: BLE001
            logger.warning("[bot] failed to register commands")

    def run_forever(self) -> None:
        self.set_bot_commands()
        backoff = 5.0
        logger.debug("[bot] waiting for commands")
        while not self.stop_event.is_set():
            try:
                updates = self.get_updates()
            except Exception:  # noqa: BLE001 — the network can drop, the bot must keep running
                self._failures += 1
                level = logging.WARNING if self._failures == 1 else logging.DEBUG
                logger.log(level, "[bot] no connection to Telegram (%s) — retry in %.0f s",
                           "connection error", backoff)
                self.stop_event.wait(backoff)
                backoff = min(backoff * 2, 300.0)
                continue
            if self._failures:
                logger.debug("[bot] connection to Telegram restored")
            self._failures, backoff = 0, 5.0
            for update in updates:
                try:
                    callback_query = update.get("callback_query")
                    if callback_query:
                        self.handle_callback_query(callback_query)
                    else:
                        self.handle_update(update)
                except Exception:  # noqa: BLE001
                    logger.exception("[bot] error processing command")

    def start_background(self) -> threading.Thread:
        self._thread = threading.Thread(target=self.run_forever, name="telegram-bot", daemon=True)
        self._thread.start()
        return self._thread

    def stop(self) -> None:
        self.stop_event.set()

    # ------------------------------------------------------------ low level send
    def _send(self, chat_id: str, text: str,
              reply_markup: Optional[Dict[str, Any]] = None) -> None:
        self.notifier.send_message(
            text, chat_id=chat_id, count=False, force=True, reply_markup=reply_markup,
        )

    def _send_file(self, chat_id: str, name: str, caption: str, photo: bool = False,
                   force: bool = True) -> None:
        path = self.output_dir / name
        if not path.exists():
            self._send(chat_id, f"File {html.escape(name)} not created yet — run analysis first.")
            return
        sender = self.notifier.send_photo if photo else self.notifier.send_document
        sender(path, caption=caption, chat_id=chat_id, force=force)

    def _edit_message(self, chat_id: str, message_id: int, text: str,
                      reply_markup: Optional[Dict[str, Any]] = None) -> None:
        """Edit an existing message (keeps one message instead of spamming new ones).

        Falls back to sending a new message when Telegram rejects the edit
        (e.g. editing the caption of a photo message).
        """
        url = TELEGRAM_API.format(token=self.notifier.token, method="editMessageText")
        try:
            response = self.session.post(url, json={
                "chat_id": chat_id,
                "message_id": message_id,
                "text": text,
                "parse_mode": "HTML",
                "reply_markup": reply_markup,
            }, timeout=self.notifier.timeout, proxies=self.notifier.proxies)
            try:
                body = response.json()
            except (ValueError, TypeError):
                body = {}
            if not isinstance(body, dict) or not body.get("ok", False):
                raise ValueError(
                    f"editMessageText rejected: HTTP {getattr(response, 'status_code', 0)} "
                    f"{body.get('description', '') if isinstance(body, dict) else ''}"
                )
        except Exception:  # noqa: BLE001 — best effort; fallback replaces the old message
            logger.debug("[bot] failed to edit message %s in chat %s", message_id, chat_id)
            # editMessageText cannot turn a photo message into a text one, so delete
            # the old message first so only one message stays visible in the chat.
            self._delete_message(chat_id, message_id)
            self._send(chat_id, text, reply_markup=reply_markup)

    def _delete_message(self, chat_id: str, message_id: int) -> None:
        """Best-effort delete of a previous message so it can be replaced by photo+text.

        ``editMessageText`` cannot change an existing text message into a photo
        message, so we delete the old one and send a fresh photo+text message.
        """
        url = TELEGRAM_API.format(token=self.notifier.token, method="deleteMessage")
        try:
            self.session.post(url, json={
                "chat_id": chat_id,
                "message_id": message_id,
            }, timeout=self.notifier.timeout, proxies=self.notifier.proxies)
        except Exception:  # noqa: BLE001 — best effort; the new message still goes through
            logger.debug("[bot] failed to delete message %s in chat %s", message_id, chat_id)

    def _answer_callback_query(self, callback_id: str, text: str) -> None:
        """Answers a callback query (removes the loading state on the button)."""
        url = TELEGRAM_API.format(token=self.notifier.token, method="answerCallbackQuery")
        try:
            self.session.post(url, json={"callback_query_id": callback_id, "text": text},
                              timeout=self.notifier.timeout, proxies=self.notifier.proxies)
        except Exception:  # noqa: BLE001 — best effort; the main response still goes through
            logger.debug("[bot] failed to answer callback query %s", callback_id)

    def _respond(self, chat_id: str, text: str, reply_markup: Optional[Dict[str, Any]],
                 message_id: Optional[int]) -> None:
        if message_id:
            self._edit_message(chat_id, int(message_id), text, reply_markup=reply_markup)
        else:
            self._send(chat_id, text, reply_markup=reply_markup)

    def _render_photo_screen(self, chat_id: str, text: str,
                             reply_markup: Optional[Dict[str, Any]],
                             message_id: Optional[int] = None) -> None:
        """Render a screen as the manifest photo with ``text`` as its caption.

        Replaces any previous message (delete + send) so the photo always
        reappears when the user returns to the screen.
        """
        if MANIFEST_IMAGE.exists():
            if message_id:
                self._delete_message(chat_id, int(message_id))
            self.notifier.send_photo(
                MANIFEST_IMAGE, caption=text[:1024], chat_id=chat_id, force=True,
                reply_markup=reply_markup,
            )
        else:
            if message_id:
                self._edit_message(chat_id, int(message_id), text, reply_markup=reply_markup)
            else:
                self._send(chat_id, text, reply_markup=reply_markup)

    # ------------------------------------------------------------ callback query
    def _parse_callback(self, data: str) -> Optional[Dict[str, Any]]:
        """Validate and parse ``category:action[:arg][:page:N]`` callback data.

        Returns a dict with category/action/arg/page or ``None`` when the data is
        not on the whitelist.  Never acts on untrusted callback payloads.
        """
        parts = data.split(":")
        if len(parts) < 2:
            return None
        category, action = parts[0], parts[1]
        if category not in CALLBACK_ACTIONS or action not in CALLBACK_ACTIONS[category]:
            return None
        arg = parts[2] if len(parts) > 2 else None
        page = 1
        for i, part in enumerate(parts):
            if part == "page" and i + 1 < len(parts):
                try:
                    page = max(1, int(parts[i + 1]))
                except ValueError:
                    page = 1
        # Validate category-specific args.
        if category == "threats" and action in ("level", "type"):
            if action == "level" and arg not in LEVEL_ORDER:
                return None
            if action == "type" and arg not in ("ip", "vulnerability"):
                return None
        if category == "settings" and action == "level" and arg not in LEVEL_ORDER:
            return None
        return {"category": category, "action": action, "arg": arg, "page": page, "raw": data}

    def handle_callback_query(self, callback_query: Dict[str, Any]) -> None:
        """Handles inline button clicks with whitelisted callback data."""
        callback_id = str(callback_query.get("id", ""))
        data = str(callback_query.get("data", ""))
        message = callback_query.get("message") or {}
        chat_id = str((message.get("chat") or {}).get("id", ""))
        message_id = message.get("message_id")

        parsed = self._parse_callback(data)
        if parsed is None:
            self._answer_callback_query(callback_id, "Unknown action")
            return
        self._answer_callback_query(callback_id, "OK")

        category = parsed["category"]
        action = parsed["action"]
        arg = parsed["arg"]
        page = parsed["page"]

        if category == "nav":
            if action == "back":
                self._navigate_back(chat_id, message_id)
            else:
                self._navigate_to(chat_id, "nav", action, None, page, message_id)
        elif category == "threats":
            self._navigate_to(chat_id, "threats", action, arg, page, message_id)
        elif category == "blocked":
            if action == "chart":
                self._send_blocklist_chart(chat_id)
            else:
                self._navigate_to(chat_id, "blocked", "list", None, page, message_id)
        elif category == "reports":
            self._navigate_to(chat_id, "reports", "list", None, page, message_id)
        elif category == "doc":
            self._send_report_doc(chat_id, action)
        elif category == "dashboard":
            self._navigate_to(chat_id, "nav", "dashboard", None, 1, message_id)
        elif category == "analytics":
            self._navigate_to(chat_id, "nav", "analytics", None, 1, message_id)
        elif category == "settings":
            if action == "notify":
                self._navigate_to(chat_id, "nav", "settings", None, 1, message_id)
            elif action == "level" and arg:
                self._navigate_to(chat_id, "nav", "settings", None, 1, message_id)

    # ------------------------------------------------------------ format helpers
    def _clamp_page(self, page: int, total: int) -> tuple:
        if total <= 0:
            return 1, 0
        pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        return max(1, min(page, pages)), pages

    # ------------------------------------------------------------ commands
    def cmd_start(self, chat_id: str) -> None:
        self._start_flow(chat_id, "nav", "main", None, 1)

    def cmd_help(self, chat_id: str) -> None:
        text = format_help()
        if MANIFEST_IMAGE.exists():
            self.notifier.send_photo(
                MANIFEST_IMAGE, caption=text[:1024], chat_id=chat_id, force=True,
                reply_markup=self._main_keyboard(),
            )
        else:
            self._send(chat_id, text, reply_markup=self._main_keyboard())

    def cmd_dashboard(self, chat_id: str) -> None:
        stats = self.service.threat_stats()
        statuses = self.service.source_statuses()
        blocked = self.service.blocked_ips()
        text = self._dashboard_text(stats, statuses, blocked)
        path = make_main_dashboard(stats, statuses, blocked,
                                   self.output_dir / "charts" / "dashboard.png")
        if path:
            # One message: photo + full text + keyboard.
            # ``text`` is already escaped by ``_dashboard_text``.
            self.notifier.send_photo(
                path, caption=text[:1024], chat_id=chat_id, force=True,
                reply_markup=self._dashboard_keyboard(),
            )
        else:
            self._send(chat_id, text[:4000], reply_markup=self._dashboard_keyboard())

    def cmd_threats(self, chat_id: str) -> None:
        stats = self.service.threat_stats()
        text = self._threats_overview_text(stats)
        path = make_threat_overview_chart(stats, self.output_dir / "charts" / "threats.png")
        if path:
            self.notifier.send_photo(
                path, caption=text[:1024], chat_id=chat_id, force=True,
                reply_markup=self._threats_keyboard(),
            )
        else:
            self._send(chat_id, text[:4000], reply_markup=self._threats_keyboard())

    def cmd_analytics(self, chat_id: str) -> None:
        statuses = self.service.source_statuses()
        health = self.service.system_health()
        text = format_analytics(statuses, health)
        path = make_source_analytics_chart(statuses, self.output_dir / "charts" / "analytics.png")
        path = make_source_analytics_chart(statuses, self.output_dir / "charts" / "analytics.png")
        if path:
            self.notifier.send_photo(
                path, caption=text[:1024], chat_id=chat_id, force=True,
                reply_markup=self._analytics_keyboard(),
            )
        else:
            self._send(chat_id, text[:4000], reply_markup=self._analytics_keyboard())

    def cmd_reports(self, chat_id: str) -> None:
        self._start_flow(chat_id, "reports", "list", None, 1)

    def cmd_blocked(self, chat_id: str) -> None:
        self._start_flow(chat_id, "blocked", "list", None, 1)

    def cmd_settings(self, chat_id: str) -> None:
        self._start_flow(chat_id, "nav", "settings", None, 1)

    # ------------------------------------------------------------ renders
    def _dashboard_text(self, stats: Dict[str, Any], statuses: List[Dict[str, Any]],
                        blocked: List[Dict[str, Any]]) -> str:
        health = self.service.system_health()
        return format_dashboard(stats, statuses, blocked, health)

    def _threats_overview_text(self, stats: Dict[str, Any]) -> str:
        return format_threats_overview(stats)

    def _show_threats_list(self, chat_id: str, action: str, arg: Optional[str],
                           page: int, message_id: Optional[int]) -> None:
        if action == "level":
            threats = self.service.threats_by_level(arg or "critical")
            title = f"{(arg or 'critical').upper()} THREATS"
            cb = f"threats:level:{arg}"
        else:
            threats = self.service.threats_by_type(arg or "ip")
            title = "IP THREATS" if arg == "ip" else "VULNERABILITIES"
            cb = f"threats:type:{arg}"
        total = len(threats)
        page, pages = self._clamp_page(page, total)
        text = format_threats_list(threats, title, page, pages)
        self._respond(chat_id, text, self._threats_list_keyboard(cb, page, pages), message_id)

    def _show_blocked(self, chat_id: str, page: int,
                      message_id: Optional[int]) -> None:
        blocked = self.service.blocked_ips()
        total = len(blocked)
        page, pages = self._clamp_page(page, total)
        text = format_blocked(blocked, page, pages)
        if message_id is None:
            # Initial call: photo + text in a single message.
            path = make_blocklist_chart(blocked, self.output_dir / "charts" / "blocklist.png")
            if path:
                self.notifier.send_photo(
                    path, caption=text[:1024], chat_id=chat_id, force=True,
                    reply_markup=self._blocked_keyboard(page, pages),
                )
                return
        self._respond(chat_id, text, self._blocked_keyboard(page, pages), message_id)

    def _show_reports(self, chat_id: str, page: int,
                      message_id: Optional[int]) -> None:
        files = self.service.report_files()
        total = len(files)
        page, pages = self._clamp_page(page, total)
        start = (page - 1) * PAGE_SIZE
        chunk = files[start:start + PAGE_SIZE]
        self._respond(chat_id, format_reports(chunk),
                      self._reports_keyboard(chunk, page, pages), message_id)

    def _settings_text(self) -> str:
        return format_settings(self.service.notification_settings())

    # ------------------------------------------------------------ keyboards
    def _main_keyboard(self) -> Dict[str, Any]:
        return {
            "inline_keyboard": [
                [{"text": "📊 Dashboard", "callback_data": "nav:dashboard"},
                 {"text": "🛡️ Threats", "callback_data": "nav:threats"}],
                [{"text": "📡 Analytics", "callback_data": "nav:analytics"},
                 {"text": "📁 Reports", "callback_data": "nav:reports"}],
                [{"text": "🚫 Blocked", "callback_data": "nav:blocked"},
                 {"text": "🔔 Settings", "callback_data": "nav:settings"}],
            ]
        }

    def _dashboard_keyboard(self) -> Dict[str, Any]:
        return {
            "inline_keyboard": [
                [{"text": "🏠 Main", "callback_data": "nav:main"}],
            ]
        }

    def _analytics_keyboard(self) -> Dict[str, Any]:
        return {
            "inline_keyboard": [
                [{"text": "🏠 Main", "callback_data": "nav:main"}],
            ]
        }

    def _threats_keyboard(self) -> Dict[str, Any]:
        level_buttons = [
            {"text": f"{LEVEL_EMOJI[lvl]} {lvl.capitalize()}",
             "callback_data": f"threats:level:{lvl}"}
            for lvl in LEVEL_ORDER
        ]
        return {
            "inline_keyboard": [
                level_buttons[:2],
                level_buttons[2:],
                [{"text": "📍 IP threats", "callback_data": "threats:type:ip"},
                 {"text": "🐛 Vulnerabilities", "callback_data": "threats:type:vulnerability"}],
                [{"text": "🏠 Main", "callback_data": "nav:main"}],
            ]
        }

    def _threats_list_keyboard(self, cb: str, page: int, pages: int) -> Dict[str, Any]:
        nav = []
        if page > 1:
            nav.append({"text": "⟨ Prev", "callback_data": f"{cb}:page:{page - 1}"})
        if page < pages:
            nav.append({"text": "Next ⟩", "callback_data": f"{cb}:page:{page + 1}"})
        rows = [nav] if nav else []
        rows.append([{"text": "⬅️ Back", "callback_data": "nav:back"}, {"text": "🏠 Main", "callback_data": "nav:main"}])
        return {"inline_keyboard": rows}

    def _blocked_keyboard(self, page: int, pages: int) -> Dict[str, Any]:
        nav = []
        if page > 1:
            nav.append({"text": "⟨ Prev", "callback_data": f"blocked:page:{page - 1}"})
        if page < pages:
            nav.append({"text": "Next ⟩", "callback_data": f"blocked:page:{page + 1}"})
        rows = [nav] if nav else []
        rows.append([{"text": "🏠 Main", "callback_data": "nav:main"}])
        return {"inline_keyboard": rows}

    def _reports_keyboard(self, files: Optional[List[Dict[str, Any]]] = None,
                          page: int = 1, pages: int = 1) -> Dict[str, Any]:
        rows = []
        # Report files in two columns.
        file_buttons = [f for f in (files or [])]
        for i in range(0, len(file_buttons), 2):
            row = []
            for f in file_buttons[i:i + 2]:
                row.append({
                    "text": f"⬇️ {html.escape(f['label'])}",
                    "callback_data": f"doc:{f['key']}",
                })
            rows.append(row)
        rows.append([{"text": "🏠 Main", "callback_data": "nav:main"}])
        return {"inline_keyboard": rows}

    def _settings_keyboard(self) -> Dict[str, Any]:
        s = self.service.notification_settings()
        master_enabled = s["enabled"]
        rows = [[
            {"text": "Disable notifications" if master_enabled else "Enable notifications",
             "callback_data": "settings:notify"}
        ]]
        # Level toggles in two columns.
        for i in range(0, len(LEVEL_ORDER), 2):
            row = []
            for lvl in LEVEL_ORDER[i:i + 2]:
                on = s["levels"].get(lvl, True)
                row.append({
                    "text": f"{'✅' if on else '❌'} {lvl.capitalize()}",
                    "callback_data": f"settings:level:{lvl}",
                })
            rows.append(row)
        rows.append([{"text": "🏠 Main", "callback_data": "nav:main"}])
        return {"inline_keyboard": rows}

    # ------------------------------------------------------------ nav renders
    def _render_nav(self, chat_id: str, category: str, message_id: Optional[int]) -> None:
        if category == "main":
            # ``editMessageText`` can't replace a photo message's media, so delete
            # the old message first and send a fresh text message with the main menu.
            if message_id:
                self._delete_message(chat_id, int(message_id))
            self._render_photo_screen(chat_id, format_start(), self._main_keyboard(), message_id)
        elif category == "threats":
            # Editing a text message isn't suitable when the current one
            # — is a photo (e.g., from the panel). Delete the old one and send photo+text.
            if message_id:
                self._delete_message(chat_id, int(message_id))
            self.cmd_threats(chat_id)
        elif category == "analytics":
            # Can't turn an existing text message into a photo message via
            # editMessageText — replace it with a fresh photo+text message.
            if message_id:
                self._delete_message(chat_id, int(message_id))
            self.cmd_analytics(chat_id)
        elif category == "reports":
            self._show_reports(chat_id, 1, message_id)
        elif category == "blocked":
            self._show_blocked(chat_id, 1, message_id)
        elif category == "settings":
            self._render_photo_screen(chat_id, self._settings_text(), self._settings_keyboard(), message_id)
        elif category == "dashboard":
            if message_id:
                self._delete_message(chat_id, int(message_id))
            self.cmd_dashboard(chat_id)

    def _render_screen(self, chat_id: str, category: str, action: str,
                       arg: Optional[str] = None, page: int = 1,
                       message_id: Optional[int] = None) -> None:
        """Render a screen, replacing ``message_id`` when it is given.

        Photo screens (main, settings, threats overview, dashboard, analytics)
        delete the previous message and send a fresh photo; text screens edit it
        in place or send a new message.
        """
        if category == "nav":
            self._render_nav(chat_id, action, message_id)
        elif category == "threats":
            self._show_threats_list(chat_id, action, arg, page, message_id)
        elif category == "blocked":
            self._show_blocked(chat_id, page, message_id)
        elif category == "reports":
            self._show_reports(chat_id, page, message_id)

    def _navigate_to(self, chat_id: str, category: str, action: str,
                     arg: Optional[str] = None, page: int = 1,
                     message_id: Optional[int] = None) -> None:
        """Push the current screen onto the per-chat history and render ``screen``.

        Only pushes when the screen actually changes, so toggles that re-render
        the same screen (notification on/off) do not pollute the stack.
        """
        screen = (category, action, arg, page)
        stack = self._nav_stack.setdefault(chat_id, [])
        if not stack or stack[-1] != screen:
            stack.append(screen)
        self._render_screen(chat_id, category, action, arg, page, message_id)

    def _navigate_back(self, chat_id: str, message_id: Optional[int]) -> None:
        """Go back one screen in the per-chat navigation history."""
        stack = self._nav_stack.get(chat_id, [])
        if len(stack) <= 1:
            # At the root screen already — (re)show the main menu.
            self._navigate_to(chat_id, "nav", "main", None, 1, message_id)
            return
        stack.pop()  # drop the current screen
        category, action, arg, page = stack[-1]
        self._render_screen(chat_id, category, action, arg, page, message_id)

    def _start_flow(self, chat_id: str, category: str, action: str,
                    arg: Optional[str] = None, page: int = 1) -> None:
        """Start a fresh navigation flow (used by top-level commands)."""
        self._nav_stack[chat_id] = [(category, action, arg, page)]
        self._render_screen(chat_id, category, action, arg, page)

    # ------------------------------------------------------------ actions
    def _send_report_doc(self, chat_id: str, key: str) -> None:
        name = {"json": "threat_report.json", "csv": "threat_report.csv",
                "html": "threat_report.html", "blocklist": "blocklist.csv"}[key]
        captions = {
            "json": "Full threat report (JSON)",
            "csv": "Threat table (CSV)",
            "html": "HTML report",
            "blocklist": "Blocked IPs list",
        }
        self._send_file(chat_id, name, captions[key], photo=False)

    def _send_analytics_chart(self, chat_id: str) -> None:
        statuses = self.service.source_statuses()
        path = make_source_analytics_chart(statuses, self.output_dir / "charts" / "analytics.png")
        if path:
            self.notifier.send_photo(path, caption="Data-source health", chat_id=chat_id, force=True)
        else:
            self._send(chat_id, "Could not generate the source chart.")

    def _send_blocklist_chart(self, chat_id: str) -> None:
        blocked = self.service.blocked_ips()
        path = make_blocklist_chart(blocked, self.output_dir / "charts" / "blocklist.png")
        if path:
            self.notifier.send_photo(path, caption="Blocked IPs (simulation)", chat_id=chat_id, force=True)
        else:
            self._send(chat_id, "Could not generate the blocklist chart.")

    def _toggle_notify(self, chat_id: str, message_id: Optional[int]) -> None:
        enabled = bool(getattr(self.notifier, "notifications_enabled", True))
        self.service.set_notification_setting("notifications", not enabled)
        self._render_photo_screen(chat_id, self._settings_text(), self._settings_keyboard(), message_id)

    def _toggle_level(self, chat_id: str, level: str, message_id: Optional[int]) -> None:
        s = self.service.notification_settings()
        enabled = s["levels"].get(level, True)
        self.service.set_notification_setting(level, not enabled)
        self._render_photo_screen(chat_id, self._settings_text(), self._settings_keyboard(), message_id)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="MANIFEST Threat Monitor Telegram bot")
    parser.add_argument("-c", "--config", type=Path, help="settings file (config/config.json)")
    parser.add_argument("--env-file", type=Path, help="secrets file (config/.env)")
    parser.add_argument("-v", "--verbose", action="count", default=0)
    parser.add_argument("--log-file", type=Path, metavar="PATH",
                      help="write logs to this file (console output is kept)")
    args = parser.parse_args(argv)
    settings = load_settings(args.config, args.env_file)
    setup_logging(settings.logs_dir, log_file=args.log_file, verbosity=args.verbose,
                  secrets=settings.secrets.values())
    bot = TelegramBot.from_settings(settings)
    if bot is None:
        logger.error("TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID not set in config/.env — bot cannot work")
        return 1
    try:
        bot.run_forever()
    except KeyboardInterrupt:
        logger.info("Bot stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
