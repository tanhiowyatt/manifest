"""Common part of HTTP clients: retries, 429 handling, and clear errors."""

from __future__ import annotations

import logging
import time
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Dict, Optional

import requests

from .. import __version__

logger = logging.getLogger(__name__)

# Error types and their user-facing descriptions.
HUMAN_ERRORS = {
    "timeout": "response wait timed out",
    "unavailable": "API unavailable",
    "rate_limit": "request limit exceeded (HTTP 429)",
    "auth": "invalid API key or no access",
    "payment_required": "paid plan required or credits exhausted (HTTP 402)",
    "not_found": "data not found (HTTP 404)",
    "http_error": "HTTP error",
    "bad_response": "invalid API response",
}

# Temporary errors for which it makes sense to retry the request.
RETRYABLE = {"timeout", "unavailable", "rate_limit"}
MAX_WAIT_SECONDS = 120.0


class SourceError(Exception):
    """Source data error with classification ``kind`` (see HUMAN_ERRORS)."""

    def __init__(self, source: str, kind: str, detail: str = "",
                 status: Optional[int] = None, retry_after: Optional[float] = None) -> None:
        self.source = source
        self.kind = kind
        self.detail = detail
        self.status = status
        self.retry_after = retry_after
        super().__init__(f"{source}: {self.human}")

    @property
    def human(self) -> str:
        base = HUMAN_ERRORS.get(self.kind, self.kind)
        return f"{base}: {self.detail}" if self.detail else base


def describe_network_error(exc: BaseException) -> str:
    """Short human-readable description of a network error (full text is logged at DEBUG)."""
    if isinstance(exc, requests.exceptions.ProxyError):
        reason = "proxy server blocked the connection"
    elif isinstance(exc, requests.exceptions.SSLError):
        reason = "TLS connection failure (site may be blocked)"
    elif isinstance(exc, requests.exceptions.ConnectionError):
        reason = "no connection to server"
    else:
        reason = "network error"
    return f"{reason} [{type(exc).__name__}]"


def _retry_after_seconds(response: Any) -> Optional[float]:
    """Value of the Retry-After header in seconds (number or date), or None."""
    headers = getattr(response, "headers", None) or {}
    value = headers.get("Retry-After") if hasattr(headers, "get") else None
    if value is None:
        return None
    try:
        return max(0.0, float(value))
    except (TypeError, ValueError):
        pass
    try:
        moment = parsedate_to_datetime(str(value))
        return max(0.0, moment.timestamp() - time.time())
    except (TypeError, ValueError, IndexError):
        return None


def _body_snippet(response: Any, limit: int = 150) -> str:
    try:
        text = str(response.text or "")
    except Exception:  # noqa: BLE001 — response body is not mandatory
        return ""
    text = " ".join(text.split())
    return text[:limit]


class ApiClient:
    """Base client: single method ``_request_json`` with retries.

    * timeout and connection drop — retry with exponential backoff ``retry_backoff``;
    * HTTP 429 — pause per Retry-After header or ``rate_limit_wait`` seconds;
    * HTTP 5xx — retry, 401/402/403/404 and other 4xx — immediate error without retry.
    """

    name = "API"

    def __init__(
        self,
        *,
        timeout: float = 15.0,
        max_retries: int = 2,
        retry_backoff: float = 2.0,
        rate_limit_wait: float = 20.0,
        session: Optional[Any] = None,
        sleep: Callable[[float], None] = time.sleep,
        proxies: Optional[Dict[str, str]] = None,
    ) -> None:
        self.timeout = float(timeout)
        self.max_retries = max(0, int(max_retries))
        self.retry_backoff = max(0.0, float(retry_backoff))
        self.rate_limit_wait = max(0.0, float(rate_limit_wait))
        self.session = session if session is not None else requests.Session()
        headers = getattr(self.session, "headers", None)
        if headers is not None and hasattr(headers, "update"):
            headers.update({"User-Agent": f"manifest-threat-monitor/{__version__}"})
        self.sleep = sleep
        self.proxies = proxies
        self.http_requests = 0
        self.errors: Dict[str, int] = {}

    def _count_error(self, kind: str) -> None:
        self.errors[kind] = self.errors.get(kind, 0) + 1

    def _request_json(self, method: str, url: str, **kwargs: Any) -> Any:
        attempt = 0
        while True:
            self.http_requests += 1
            error: Optional[SourceError]
            try:
                if self.proxies:
                    kwargs.setdefault("proxies", self.proxies)
                response = self.session.request(method, url, timeout=self.timeout, **kwargs)
            except requests.Timeout:
                error = SourceError(self.name, "timeout", f"no response within {self.timeout:g} s")
            except requests.RequestException as exc:  # no network, DNS, SSL, proxy…
                logger.debug("[%s] network error: %s", self.name, exc)
                error = SourceError(self.name, "unavailable", describe_network_error(exc))
            else:
                payload, error = self._classify(response)
                if error is None:
                    return payload

            if error.kind not in RETRYABLE or attempt >= self.max_retries:
                raise error  # error accounting is in the specific client's handler
            delay = self._retry_delay(error, attempt)
            logger.warning("[%s] %s — retry in %.0f s (attempt %d of %d)",
                           self.name, error.human, delay, attempt + 2, self.max_retries + 1)
            self.sleep(delay)
            attempt += 1

    def _classify(self, response: Any):
        status = int(getattr(response, "status_code", 0) or 0)
        if status == 429:
            return None, SourceError(self.name, "rate_limit", "", status,
                                     retry_after=_retry_after_seconds(response))
        if status >= 500:
            return None, SourceError(self.name, "unavailable", f"server returned HTTP {status}", status)
        if status in (401, 403):
            return None, SourceError(self.name, "auth", f"HTTP {status}", status)
        if status == 402:
            return None, SourceError(self.name, "payment_required", "", status)
        if status == 404:
            return None, SourceError(self.name, "not_found", "", status)
        if status >= 400:
            return None, SourceError(self.name, "http_error", f"HTTP {status} {_body_snippet(response)}".strip(), status)
        try:
            return response.json(), None
        except ValueError:
            return None, SourceError(self.name, "bad_response", "response not in JSON format", status)

    def _retry_delay(self, error: SourceError, attempt: int) -> float:
        if error.kind == "rate_limit":
            if error.retry_after is not None:
                delay = error.retry_after
            else:
                delay = self.rate_limit_wait * (attempt + 1)
        else:
            delay = self.retry_backoff * (2 ** attempt)
        return max(0.0, min(delay, MAX_WAIT_SECONDS))
