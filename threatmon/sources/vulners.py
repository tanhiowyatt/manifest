"""Source 3: Vulners vulnerability database.

Uses two API methods:

* ``POST /api/v3/search/id/`` — CVE details by identifier (CVSS, title).
  Since December 2025 this method is free for all keys, so it's the primary one:
  CVEs are taken from Suricata signatures, and Vulners returns their CVSS.
* ``POST /api/v4/audit/software`` — vulnerabilities for a specific software version (by CPE),
  found in traffic. The method consumes credits; on a 402 response it's disabled
  for the rest of the run, and the program continues with search/id data.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional

from ..models import SoftwareItem
from ..utils import chunks, normalize_cve
from .base import ApiClient, SourceError

logger = logging.getLogger(__name__)

VULNERS_ID_URL = "https://vulners.com/api/v3/search/id/"
VULNERS_AUDIT_URL = "https://vulners.com/api/v4/audit/software"

ID_FIELDS = ["id", "type", "title", "description", "published", "href",
             "cvss", "cvss2", "cvss3", "metrics", "cvelist"]
AUDIT_FIELDS = ["title", "type", "href", "published", "metrics", "cvelist"]

# Where in the Vulners document CVSS may be found, and how much the score
# version can be trusted: 3 — CVSS v3.x, 2 — version not specified, 1 — outdated CVSS v2.
CVSS_PATHS = (
    (("cvss3", "cvssV3", "baseScore"), 3),
    (("cvss3", "baseScore"), 3),
    (("metrics", "cvss", "score"), 2),
    (("cvss", "score"), 2),
    (("cvss2", "cvssV2", "baseScore"), 1),
)
_IDS_PER_REQUEST = 100  # API limit on the number of identifiers in one request


@dataclass
class VulnInfo:
    id: str
    cvss: Optional[float] = None
    title: str = ""
    published: str = ""
    href: str = ""
    source: str = "vulners:id"
    software: str = ""
    cvelist: List[str] = field(default_factory=list)


def _dig(doc: Any, path: Iterable[str]) -> Any:
    for key in path:
        if not isinstance(doc, dict):
            return None
        doc = doc.get(key)
    return doc


def _to_score(value: Any) -> Optional[float]:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if 0.0 < score <= 10.0 else None


def extract_cvss(documents: Iterable[Any]) -> Optional[float]:
    """Best CVSS estimate from a set of documents (preference — CVSS v3)."""
    best = None
    for doc in documents:
        for path, rank in CVSS_PATHS:
            score = _to_score(_dig(doc, path))
            if score is not None and (best is None or (rank, score) > best):
                best = (rank, score)
    return best[1] if best else None


def _raise_api_error(payload: Any) -> None:
    """Vulners v3 reports an error via result=error even at HTTP 200."""
    if isinstance(payload, dict) and str(payload.get("result", "")).lower() == "error":
        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        message = str(data.get("error") or "API returned an error")[:150]
        lowered = message.lower()
        if any(word in lowered for word in ("credit", "payment", "licen", "subscription", "plan")):
            kind = "payment_required"
        elif "key" in lowered or "auth" in lowered:
            kind = "auth"
        else:
            kind = "http_error"
        raise SourceError("Vulners", kind, message)


def extract_documents(payload: Any) -> Dict[str, Dict[str, Any]]:
    """Documents from the search/id response as {ID: document}.

    Supports variants ``{"data": {"documents": {...}}}``, ``{"data": {...}}``
    and a "flat" object where keys are identifiers.
    """
    _raise_api_error(payload)
    data = payload.get("data", payload) if isinstance(payload, dict) else payload
    if isinstance(data, dict) and isinstance(data.get("documents"), (dict, list)):
        data = data["documents"]
    documents: Dict[str, Dict[str, Any]] = {}
    if isinstance(data, dict):
        for key, doc in data.items():
            if isinstance(doc, dict):
                documents[str(doc.get("id") or key).upper()] = doc
    elif isinstance(data, list):
        for doc in data:
            if isinstance(doc, dict) and doc.get("id"):
                documents[str(doc["id"]).upper()] = doc
    return documents


def build_cve_info(cve: str, documents: Dict[str, Dict[str, Any]]) -> Optional[VulnInfo]:
    candidates = [doc for doc in (documents.get(cve), documents.get(f"NVD:{cve}")) if doc]
    if not candidates:
        return None
    title = ""
    for doc in candidates:
        text = str(doc.get("title") or "").strip()
        if text and text.upper() != cve:
            title = text
            break
    if not title:
        for doc in candidates:
            text = " ".join(str(doc.get("description") or "").split())
            if text:
                title = text if len(text) <= 140 else text[:139] + "…"
                break
    first = candidates[0]
    return VulnInfo(
        id=cve,
        cvss=extract_cvss(candidates),
        title=title,
        published=str(first.get("published") or ""),
        href=str(first.get("href") or f"https://vulners.com/cve/{cve}"),
        source="vulners:id",
    )


def parse_audit_response(payload: Any, label: str) -> List[VulnInfo]:
    """Vulnerabilities from the audit/software response (v4: {"result": [{"vulnerabilities": [...]}, ...]})."""
    _raise_api_error(payload)
    entries: Any = payload
    if isinstance(payload, dict):
        entries = payload.get("result", payload.get("data", []))
    if isinstance(entries, dict):
        entries = entries.get("result") or entries.get("software") or [entries]
    vulns: List[VulnInfo] = []
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        for item in entry.get("vulnerabilities") or []:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            cvelist = [c for c in (normalize_cve(x) for x in item.get("cvelist") or []) if c]
            vulns.append(VulnInfo(
                id=str(item["id"]),
                cvss=extract_cvss([item]),
                title=" ".join(str(item.get("title") or "").split())[:200],
                published=str(item.get("published") or ""),
                href=str(item.get("href") or ""),
                source="vulners:audit",
                software=label,
                cvelist=cvelist,
            ))
    return vulns


class VulnersClient(ApiClient):
    name = "Vulners"

    def __init__(self, api_key: str, *, enabled: bool = True, software_audit: bool = True,
                 max_vulns_per_software: int = 10, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.api_key = (api_key or "").strip()
        self.max_vulns_per_software = max(1, int(max_vulns_per_software))
        self.disabled_reason = ""
        if not enabled:
            self.disabled_reason = "disabled by settings (VULNERS_ENABLED / --no-vulners / --offline / config.json)"
        elif not self.api_key:
            self.disabled_reason = "VULNERS_API_KEY not set in config/.env"
        self.audit_disabled_reason = "" if software_audit else "software version search disabled in config.json"
        self.cve_cache: Dict[str, VulnInfo] = {}
        self.audit_cache: Dict[str, List[VulnInfo]] = {}
        self.cve_requests = 0
        self.audit_requests = 0

    def _headers(self) -> Dict[str, str]:
        return {"X-Api-Key": self.api_key, "Content-Type": "application/json"}

    def _handle_error(self, err: SourceError, feature: str) -> None:
        self._count_error(err.kind)
        if err.kind == "payment_required" and feature == "audit":
            self.audit_disabled_reason = ("software version vulnerability search requires Vulners credits "
                                          "(HTTP 402) — using CVEs from Suricata alerts")
            logger.warning("[Vulners] %s", self.audit_disabled_reason)
            return
        if err.kind in ("auth", "payment_required"):
            self.disabled_reason = f"Vulners rejected the request: {err.human}"
        elif err.kind in ("unavailable", "timeout", "rate_limit"):
            self.disabled_reason = f"Vulners: {err.human}"
        logger.warning("[Vulners] %s", err.human)
        if self.disabled_reason:
            logger.warning("[Vulners] further requests skipped: %s. Continuing with other sources",
                           self.disabled_reason)

    def lookup_cves(self, cve_ids: Iterable[str]) -> Dict[str, VulnInfo]:
        """CVSS and description for a list of CVEs (free search/id method)."""
        wanted = sorted({c for c in (normalize_cve(x) for x in cve_ids) if c})
        result = {cve: self.cve_cache[cve] for cve in wanted if cve in self.cve_cache}
        todo = [cve for cve in wanted if cve not in result]
        if not todo or self.disabled_reason:
            return result
        for batch in chunks(todo, _IDS_PER_REQUEST // 2):
            ids: List[str] = []
            for cve in batch:
                ids += [cve, f"NVD:{cve}"]  # NVD record contains CVSS scores
            self.cve_requests += 1
            try:
                payload = self._request_json("POST", VULNERS_ID_URL, headers=self._headers(),
                                             json={"id": ids, "fields": ID_FIELDS})
                documents = extract_documents(payload)
            except SourceError as err:
                self._handle_error(err, "id")
                break
            found = 0
            for cve in batch:
                info = build_cve_info(cve, documents)
                if info is not None:
                    result[cve] = self.cve_cache[cve] = info
                    found += 1
            logger.info("[Vulners] data received for %d of %d CVEs", found, len(batch))
        return result

    def audit_software(self, items: Iterable[SoftwareItem]) -> Dict[str, List[VulnInfo]]:
        """Vulnerabilities for detected software versions (audit/software method, consumes credits)."""
        results: Dict[str, List[VulnInfo]] = {}
        unique: Dict[str, SoftwareItem] = {}
        for item in items:
            unique.setdefault(item.key, item)
        for key, item in unique.items():
            if key in self.audit_cache:
                results[key] = self.audit_cache[key]
                continue
            if self.disabled_reason or self.audit_disabled_reason:
                break
            cpe: Dict[str, str] = {"part": "a", "vendor": item.vendor,
                                   "product": item.product, "version": item.version}
            if item.update:
                cpe["update"] = item.update
            self.audit_requests += 1
            try:
                payload = self._request_json(
                    "POST", VULNERS_AUDIT_URL, headers=self._headers(),
                    json={"software": [cpe], "match": "partial", "fields": AUDIT_FIELDS},
                )
                vulns = parse_audit_response(payload, item.label)
            except SourceError as err:
                self._handle_error(err, "audit")
                continue
            vulns.sort(key=lambda v: v.cvss or 0.0, reverse=True)
            results[key] = self.audit_cache[key] = vulns[: self.max_vulns_per_software]
            logger.info("[Vulners] %s: vulnerabilities found — %d", item.label, len(vulns))
        return results

    def summary(self) -> Dict[str, Any]:
        made = self.cve_requests + self.audit_requests
        if made == 0 and self.disabled_reason:
            status = "disabled"
        elif self.errors:
            status = "partial" if made > sum(self.errors.values()) else "unavailable"
        elif self.audit_disabled_reason and self.audit_requests:
            status = "partial"
        else:
            status = "ok"
        return {
            "status": status,
            "cve_requests": self.cve_requests,
            "software_requests": self.audit_requests,
            "errors": dict(self.errors),
            "message": "; ".join(m for m in (self.disabled_reason, self.audit_disabled_reason) if m),
        }
