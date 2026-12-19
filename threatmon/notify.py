"""Telegram notifications via the Bot API (sendMessage and others).

If the token or chat_id is not set, sending is disabled (--dry-run) or
api.telegram.org is unavailable, the notification text is only written to the log —
this is "notification simulation", the program keeps running.
"""

from __future__ import annotations

import html
import json
import logging
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

from .models import LEVELS
from .sources.base import describe_network_error
from .utils import iso, utc_now

logger = logging.getLogger(__name__)

TELEGRAM_API = "https://api.telegram.org/bot{token}/{method}"
_TAG_RE = re.compile(r"<[^>]+>")
_MAX_TEXT = 4000  # Telegram limit — 4096 characters


def html_to_text(text: str) -> str:
    """Text without HTML markup — for console output."""
    return html.unescape(_TAG_RE.sub("", text))


@dataclass
class NotificationEntry:
    """One record in the notification history."""
    timestamp: str
    chat_id: str
    type: str          # "alert", "summary", "command", "file"
    text: str          # truncated message text
    success: bool


class NotificationHistory:
    """Stores sent notifications in a JSON file for later review via /history command."""

    def __init__(self, path: Path, max_entries: int = 100):
        self.path = path
        self.max_entries = max_entries
        self.entries: List[NotificationEntry] = []
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                self.entries = [NotificationEntry(**e) for e in data if isinstance(e, dict)]
        except (OSError, ValueError, TypeError):
            self.entries = []

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = [asdict(e) for e in self.entries[-self.max_entries:]]
        self.path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def add(self, entry: NotificationEntry) -> None:
        self.entries.append(entry)
        self.save()

    def get_recent(self, limit: int = 10) -> List[NotificationEntry]:
        return self.entries[-limit:]


class TelegramNotifier:
    def __init__(
        self,
        token: str,
        chat_id: str,
        *,
        enabled: bool = True,
        timeout: float = 10.0,
        proxy: str = "",
        max_messages: int = 10,
        min_interval: float = 20.0,
        session: Optional[Any] = None,
        sleep: Callable[[float], None] = time.sleep,
        sticky_disable: bool = True,
        history_file: Optional[Path] = None,
    ) -> None:
        # sticky_disable: after a network error, stop trying until the end of the run.
        # For a long-lived bot it's disabled — the connection may recover.
        self.sticky_disable = sticky_disable
        self.token = (token or "").strip()
        self.chat_id = str(chat_id or "").strip()
        self.timeout = float(timeout)
        self.max_messages = max(0, int(max_messages))
        self.min_interval = max(0.0, float(min_interval))
        self._last_send_time: float = 0.0
        self.session = session if session is not None else requests.Session()
        self.proxies = {"http": proxy, "https": proxy} if proxy else None
        self.sleep = sleep
        self.sent = 0
        self.failed = 0
        self.disabled_reason = ""
        self.just_disabled = False
        if not enabled:
            self.disabled_reason = "sending to Telegram disabled (TELEGRAM_ENABLED / --dry-run / --offline / config.json)"
        elif not self.token or not self.chat_id:
            self.disabled_reason = "TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID not set in config/.env"

        self.history: Optional[NotificationHistory] = None
        self._state_path: Optional[Path] = None
        # Per-level notification toggles (critical / high / medium / low).
        self._levels: Dict[str, bool] = {lvl: True for lvl in LEVELS}
        if history_file is not None:
            self.history = NotificationHistory(history_file)
            self._state_path = history_file.parent / "notification_state.json"
            self._load_state()
        else:
            self.history = None
        self.notifications_enabled = True
        self._load_state()

    # ----- notification on/off toggle -----
    def _load_state(self) -> None:
        if self._state_path is None:
            return
        try:
            data = json.loads(self._state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            data = {}
        self.notifications_enabled = bool(data.get("enabled", True))
        levels = data.get("levels")
        if isinstance(levels, dict):
            self._levels = {str(k): bool(v) for k, v in levels.items()}
        else:
            self._levels = {lvl: True for lvl in LEVELS}

    def _save_state(self) -> None:
        if self._state_path is None:
            return
        try:
            self._state_path.parent.mkdir(parents=True, exist_ok=True)
            self._state_path.write_text(
                json.dumps({
                    "enabled": self.notifications_enabled,
                    "levels": self._levels,
                }, indent=2), encoding="utf-8"
            )
        except OSError:
            logger.debug("Could not save notification state to %s", self._state_path)

    # ----- per-level notification toggles -----
    def get_level_enabled(self, level: str) -> bool:
        """Whether notifications for a given risk level are enabled."""
        return bool(self._levels.get(level, True))

    def set_level_enabled(self, level: str, value: bool) -> None:
        """Enable/disable notifications for a given risk level and persist the choice."""
        self._levels[level] = bool(value)
        self._save_state()

    def enable_notifications(self) -> None:
        self.notifications_enabled = True
        self._save_state()

    def disable_notifications(self) -> None:
        self.notifications_enabled = False
        self._save_state()

    @property
    def active(self) -> bool:
        return not self.disabled_reason and self.notifications_enabled

    @property
    def user_disabled(self) -> bool:
        return not self.notifications_enabled

    # ------------------------------------------------------------- internals
    def _fail(self, reason: str, disable: bool = False) -> Tuple[bool, str]:
        self.failed += 1
        logger.warning("[Telegram] %s", reason)
        if disable and self.sticky_disable and not self.disabled_reason:
            self.disabled_reason = reason
            self.just_disabled = True
            logger.warning("[Telegram] notifications only in the log from now on. If api.telegram.org "
                           "is blocked, set TELEGRAM_PROXY in config/.env")
        return False, reason

    def _mask_token(self, text: str) -> str:
        """Mask the bot token inside a string (URLs, exceptions) so it never
        reaches the logs."""
        if not self.token:
            return text
        return text.replace(self.token, "***")

    def _call(self, method: str, *, json_body: Optional[Dict[str, Any]] = None,
              data: Optional[Dict[str, Any]] = None,
              files: Optional[Dict[str, Any]] = None) -> Tuple[bool, str]:
        url = TELEGRAM_API.format(token=self.token, method=method)
        for attempt in range(2):
            try:
                response = self.session.post(url, json=json_body, data=data, files=files,
                                             timeout=self.timeout, proxies=self.proxies)
            except requests.Timeout:
                return self._fail(f"Telegram did not respond within {self.timeout:g} s", disable=True)
            except requests.RequestException as exc:
                logger.debug("[Telegram] network error: %s", self._mask_token(str(exc)))
                return self._fail(f"api.telegram.org unavailable: {describe_network_error(exc)}", disable=True)
            try:
                body = response.json()
            except ValueError:
                body = {}
            if not isinstance(body, dict):
                body = {}
            status = int(getattr(response, "status_code", 0) or 0)
            if status == 200 and body.get("ok", True):
                return True, "sent"
            description = str(body.get("description") or f"HTTP {status}")
            if status == 429:
                params = body.get("parameters") if isinstance(body.get("parameters"), dict) else {}
                try:
                    retry_after = float(params.get("retry_after", 1))
                except (TypeError, ValueError):
                    retry_after = 1.0
                if attempt == 0 and retry_after <= 30:
                    logger.warning("[Telegram] message limit (HTTP 429) — retry in %.0f s", retry_after)
                    self.sleep(retry_after)
                    continue
                return self._fail("Telegram message limit exceeded (HTTP 429)")
            if status == 401:
                return self._fail("Telegram rejected the bot token (HTTP 401)", disable=True)
            lowered = description.lower()
            fatal = "chat not found" in lowered or "bot was blocked" in lowered
            return self._fail(f"Telegram: {description}", disable=fatal)
        return self._fail("Telegram: message not sent")

    # ---------------------------------------------------------------- public
    def send_message(self, text: str, chat_id: Optional[str] = None, count: bool = True,
                     reply_markup: Optional[Dict[str, Any]] = None, force: bool = False) -> Tuple[bool, str]:
        """Sends a message (Telegram HTML markup). Returns (success, explanation).

        When ``force`` is True, the message is sent regardless of the
        notifications-enabled toggle — used for bot command responses.
        """
        target_chat = chat_id or self.chat_id
        short_text = html_to_text(text)[:200]

        if not self.active and not force:
            # Sending simulation: the full notification text is saved to the operation log.
            reason = self.disabled_reason or (
                "notifications disabled by user" if self.user_disabled else "unknown"
            )
            logger.debug("[Telegram] not sent (%s): %s", reason,
                         short_text.replace("\n", " | "))
            if self.history is not None:
                self.history.add(NotificationEntry(
                    timestamp=iso(utc_now()),
                    chat_id=target_chat,
                    type="message",
                    text=short_text,
                    success=False,
                ))
            return False, self.disabled_reason
        if count and self.sent >= self.max_messages:
            reason = f"limit of {self.max_messages} messages per run reached"
            if self.history is not None:
                self.history.add(NotificationEntry(
                    timestamp=iso(utc_now()),
                    chat_id=target_chat,
                    type="message",
                    text=short_text,
                    success=False,
                ))
            return False, reason
        # Rate limiting: enforce a minimum interval between messages so
        # notifications are spaced out instead of arriving in a burst.
        if not force and self.min_interval > 0:
            elapsed = time.monotonic() - self._last_send_time
            if elapsed < self.min_interval:
                self.sleep(self.min_interval - elapsed)
        body: Dict[str, Any] = {
            "chat_id": target_chat,
            "text": text[:_MAX_TEXT],
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        if reply_markup is not None:
            body["reply_markup"] = reply_markup
        ok, info = self._call("sendMessage", json_body=body)
        self._last_send_time = time.monotonic()
        if ok and count:
            self.sent += 1
        if not ok:
            logger.debug("[Telegram] text of unsent notification: %s",
                         short_text.replace("\n", " | "))
        if self.history is not None:
            self.history.add(NotificationEntry(
                timestamp=iso(utc_now()),
                chat_id=target_chat,
                type="message",
                text=short_text,
                success=ok,
            ))
        return ok, info

    def _send_file(self, method: str, field: str, path: Path, caption: str,
                   chat_id: Optional[str], force: bool = False,
                   reply_markup: Optional[Dict[str, Any]] = None) -> Tuple[bool, str]:
        if not self.active and not force:
            return False, self.disabled_reason
        # Rate limiting: enforce a minimum interval between messages.
        if not force and self.min_interval > 0:
            elapsed = time.monotonic() - self._last_send_time
            if elapsed < self.min_interval:
                self.sleep(self.min_interval - elapsed)
        try:
            content = Path(path).read_bytes()
        except OSError as exc:
            return self._fail(f"file {Path(path).name} not read: {exc}")
        data: Dict[str, Any] = {"chat_id": chat_id or self.chat_id,
                                "caption": caption[:1024], "parse_mode": "HTML"}
        if reply_markup is not None:
            data["reply_markup"] = json.dumps(reply_markup)
        ok, info = self._call(method, data=data,
                              files={field: (Path(path).name, content)})
        self._last_send_time = time.monotonic()
        return ok, info

    def send_photo(self, path: Path, caption: str = "", chat_id: Optional[str] = None,
                   force: bool = False,
                   reply_markup: Optional[Dict[str, Any]] = None) -> Tuple[bool, str]:
        return self._send_file("sendPhoto", "photo", path, caption, chat_id, force=force,
                               reply_markup=reply_markup)

    def send_document(self, path: Path, caption: str = "", chat_id: Optional[str] = None,
                      force: bool = False) -> Tuple[bool, str]:
        return self._send_file("sendDocument", "document", path, caption, chat_id, force=force)

    def send_media_group(self, paths: List[Path], captions: List[str],
                         chat_id: Optional[str] = None, force: bool = False) -> Tuple[bool, str]:
        """Send multiple photos as a media group (album) in one Telegram message."""
        if not self.active and not force:
            return False, self.disabled_reason
        try:
            files: Dict[str, Tuple[str, bytes]] = {}
            media: List[Dict[str, str]] = []
            for i, (path, caption) in enumerate(zip(paths, captions)):
                field = f"photo_{i}"
                content = Path(path).read_bytes()
                files[field] = (Path(path).name, content)
                media.append({
                    "type": "photo",
                    "media": f"attach://{field}",
                    "caption": caption if i == 0 else "",
                    "parse_mode": "HTML",
                })
        except OSError as exc:
            return self._fail(f"file not read: {exc}")
        data = {
            "chat_id": chat_id or self.chat_id,
            "media": json.dumps(media),
            "parse_mode": "HTML",
        }
        return self._call("sendMediaGroup", data=data, files=files)

    def summary(self) -> Dict[str, Any]:
        if self.sent and self.failed:
            status = "partial"
        elif self.sent:
            status = "ok"
        elif self.failed:
            status = "unavailable"
        else:
            status = "disabled" if self.disabled_reason else "ok"
        return {"status": status, "sent": self.sent, "failed": self.failed, "message": self.disabled_reason}
