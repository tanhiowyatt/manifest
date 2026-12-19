"""Small helper functions shared across modules."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator, List, Optional, Sequence, TypeVar

T = TypeVar("T")

CVE_RE = re.compile(r"CVE[-_](\d{4})[-_](\d{4,7})", re.IGNORECASE)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    """Time in ISO 8601 format (UTC), e.g. 2026-12-11T12:00:00Z."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(value: str) -> Optional[datetime]:
    """Parses time written by :func:`iso`; returns None on error."""
    try:
        return datetime.strptime(value.strip(), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (AttributeError, ValueError):
        return None


def is_valid_ip(value: object) -> bool:
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def is_public_ip(value: object) -> bool:
    """True for globally routable addresses (worth checking in VirusTotal).

    Private networks (10.0.0.0/8, 192.168.0.0/16…), loopback and documentation
    networks (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are not considered public.
    """
    try:
        return ipaddress.ip_address(str(value).strip()).is_global
    except ValueError:
        return False


def normalize_cve(value: object) -> Optional[str]:
    """Converts identifier to CVE-2021-44228 form (Suricata writes CVE_2021_44228)."""
    match = CVE_RE.search(str(value or ""))
    if not match:
        return None
    return f"CVE-{match.group(1)}-{match.group(2)}"


def find_cves(texts: Iterable[object]) -> List[str]:
    """All CVE identifiers from a set of strings, deduplicated, in order of appearance."""
    found: List[str] = []
    for text in texts:
        for match in CVE_RE.finditer(str(text or "")):
            cve = f"CVE-{match.group(1)}-{match.group(2)}"
            if cve not in found:
                found.append(cve)
    return found


def plural(number: int, forms: Sequence[str]) -> str:
    """Russian inflection after a number: plural(3, ("alert", "alerts", "alerts")) -> "alerts"."""
    n = abs(int(number)) % 100
    if 11 <= n <= 14:
        return forms[2]
    if n % 10 == 1:
        return forms[0]
    if 2 <= n % 10 <= 4:
        return forms[1]
    return forms[2]


def clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def chunks(items: Sequence[T], size: int) -> Iterator[Sequence[T]]:
    for start in range(0, len(items), size):
        yield items[start:start + size]


def display_path(path: Path) -> str:
    """Path relative to the project root — so personal directories don't end up in the report."""
    try:
        return Path(path).resolve().relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        return Path(path).name
