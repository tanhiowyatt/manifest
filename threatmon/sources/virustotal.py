"""Source 2: IP reputation in VirusTotal (API v3).

Request ``GET https://www.virustotal.com/api/v3/ip_addresses/{ip}`` with the
``x-apikey`` header. The response ``last_analysis_stats`` is used: how many
antivirus engines consider the address malicious (malicious) or suspicious
(suspicious).

A free key is limited to 4 requests per minute and 500 per day, so the client
pauses between requests and caches responses on disk.
"""

from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from ..utils import is_public_ip
from .base import ApiClient, SourceError

logger = logging.getLogger(__name__)

VT_IP_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"

STATUS = {
    "ok": "checked",
    "cached": "from cache",
    "not_found": "no data in VirusTotal",
    "skipped_private": "internal address — not checked",
    "skipped_no_key": "no API key",
    "skipped_limit": "check limit exceeded per run",
    "disabled": "source disabled",
    "error": "request error",
}


@dataclass
class IpReputation:
    ip: str
    status: str
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    reputation: int = 0
    country: str = ""
    as_owner: str = ""
    message: str = ""

    @property
    def has_data(self) -> bool:
        """Is there reliable information (including "VirusTotal knows nothing")."""
        return self.status in ("ok", "cached", "not_found")

    @property
    def engines(self) -> int:
        return self.malicious + self.suspicious + self.harmless + self.undetected


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def parse_ip_report(ip: str, payload: Any) -> IpReputation:
    """Parses the VirusTotal response; on unexpected structure — SourceError(bad_response)."""
    try:
        attributes = payload["data"]["attributes"]
    except (KeyError, TypeError):
        raise SourceError("VirusTotal", "bad_response", "response has no data.attributes") from None
    if not isinstance(attributes, dict):
        raise SourceError("VirusTotal", "bad_response", "data.attributes is not an object")
    stats = attributes.get("last_analysis_stats") or {}
    if not isinstance(stats, dict):
        stats = {}
    return IpReputation(
        ip=ip,
        status="ok",
        malicious=_as_int(stats.get("malicious")),
        suspicious=_as_int(stats.get("suspicious")),
        harmless=_as_int(stats.get("harmless")),
        undetected=_as_int(stats.get("undetected")),
        reputation=_as_int(attributes.get("reputation")),
        country=str(attributes.get("country") or ""),
        as_owner=str(attributes.get("as_owner") or ""),
    )


class VirusTotalClient(ApiClient):
    name = "VirusTotal"

    def __init__(
        self,
        api_key: str,
        *,
        enabled: bool = True,
        min_interval: float = 15.0,
        max_lookups: int = 10,
        cache_path: Optional[Path] = None,
        cache_ttl_hours: float = 24.0,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.api_key = (api_key or "").strip()
        self.min_interval = max(0.0, float(min_interval))
        self.max_lookups = max(0, int(max_lookups))
        self.cache_path = Path(cache_path) if cache_path else None
        self.cache_ttl = max(0.0, float(cache_ttl_hours)) * 3600
        self.clock = clock
        self.monotonic = monotonic
        self.lookups = 0
        self.cache_hits = 0
        self._last_request_at: Optional[float] = None
        self.disabled_reason = ""
        self.skip_status = "disabled"
        if not enabled:
            self.disabled_reason = "disabled by settings (VT_ENABLED / --no-vt / --offline / config.json)"
        elif not self.api_key:
            self.disabled_reason = "VT_API_KEY not set in config/.env"
            self.skip_status = "skipped_no_key"
        self._cache: Dict[str, Any] = self._load_cache()

    # ----------------------------------------------------------------- cache
    def _load_cache(self) -> Dict[str, Any]:
        if not self.cache_path or not self.cache_path.exists():
            return {}
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            logger.warning("[VirusTotal] cache %s damaged (%s) — will be recreated", self.cache_path.name, exc)
            return {}
        return data if isinstance(data, dict) else {}

    def _cache_get(self, ip: str) -> Optional[IpReputation]:
        entry = self._cache.get(ip)
        if not isinstance(entry, dict) or self.cache_ttl <= 0:
            return None
        try:
            if self.clock() - float(entry.get("saved_at", 0)) > self.cache_ttl:
                return None
            known = {f.name for f in fields(IpReputation)}
            data = {k: v for k, v in dict(entry["data"]).items() if k in known}
            rep = IpReputation(**data)
        except (KeyError, TypeError, ValueError):
            return None
        rep.status = "cached"
        return rep

    def _cache_put(self, rep: IpReputation) -> None:
        if not self.cache_path:
            return
        self._cache[rep.ip] = {"saved_at": self.clock(), "data": asdict(rep)}
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.cache_path.with_name(self.cache_path.name + ".tmp")
            tmp.write_text(json.dumps(self._cache, ensure_ascii=False, indent=1), encoding="utf-8")
            os.replace(tmp, self.cache_path)
        except OSError as exc:
            logger.warning("[VirusTotal] failed to save cache: %s", exc)

    # --------------------------------------------------------------- lookups
    def _throttle(self) -> None:
        if self._last_request_at is not None and self.min_interval > 0:
            wait = self.min_interval - (self.monotonic() - self._last_request_at)
            if wait > 0:
                logger.info("[VirusTotal] pause %.0f s — free API limit (4 requests per minute)", wait)
                self.sleep(wait)
        self._last_request_at = self.monotonic()

    def check_ip(self, ip: str) -> IpReputation:
        """IP reputation. Never raises: problems are reflected in the status field."""
        if not is_public_ip(ip):
            return IpReputation(ip, "skipped_private", message="private or reserved address")
        cached = self._cache_get(ip)
        if cached is not None:
            self.cache_hits += 1
            return cached
        if self.disabled_reason:
            return IpReputation(ip, self.skip_status, message=self.disabled_reason)
        if self.lookups >= self.max_lookups:
            return IpReputation(ip, "skipped_limit", message=f"no more than {self.max_lookups} requests per run")

        self._throttle()
        self.lookups += 1
        try:
            payload = self._request_json(
                "GET", VT_IP_URL.format(ip=ip),
                headers={"x-apikey": self.api_key, "accept": "application/json"},
            )
            rep = parse_ip_report(ip, payload)
        except SourceError as err:
            return self._handle_error(ip, err)

        self._cache_put(rep)
        logger.info("[VirusTotal] %s: malicious — %d, suspicious — %d (engines: %d)",
                    ip, rep.malicious, rep.suspicious, rep.engines)
        return rep

    def _handle_error(self, ip: str, err: SourceError) -> IpReputation:
        if err.kind == "not_found":  # "no data" is a response, not a failure
            rep = IpReputation(ip, "not_found", message="VirusTotal does not know this address")
            self._cache_put(rep)
            return rep
        self._count_error(err.kind)
        if err.kind == "auth":
            self.disabled_reason = "VirusTotal rejected the key (check VT_API_KEY)"
        elif err.kind == "rate_limit":
            self.disabled_reason = "VirusTotal request limit exhausted (HTTP 429)"
        elif err.kind in ("unavailable", "timeout"):
            self.disabled_reason = f"VirusTotal: {err.human}"
        logger.warning("[VirusTotal] %s: %s", ip, err.human)
        if self.disabled_reason:
            logger.warning("[VirusTotal] further requests skipped: %s. Continuing with other sources",
                           self.disabled_reason)
        return IpReputation(ip, "error", message=err.human)

    def summary(self) -> Dict[str, Any]:
        if self.lookups == 0 and self.cache_hits == 0 and self.disabled_reason:
            status = "disabled"
        elif self.errors:
            status = "partial" if (self.lookups > sum(self.errors.values()) or self.cache_hits) else "unavailable"
        else:
            status = "ok"
        return {
            "status": status,
            "requests": self.lookups,
            "cache_hits": self.cache_hits,
            "errors": dict(self.errors),
            "message": self.disabled_reason,
        }
