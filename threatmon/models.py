"""Data structures exchanged between pipeline stages."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

LEVELS = ("low", "medium", "high", "critical")
LEVEL = {"low": "low", "medium": "medium", "high": "high", "critical": "critical"}
LEVEL_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}
TYPE = {"ip": "suspicious IP", "vulnerability": "vulnerability"}


@dataclass
class SoftwareItem:
    """Software observed in traffic (HTTP server banner, SSH server version)."""

    host: str
    vendor: str
    product: str
    version: str
    update: str = ""
    label: str = ""
    banner: str = ""

    @property
    def key(self) -> str:
        return f"{self.vendor}:{self.product}:{self.version}{self.update}"


@dataclass
class IpActivity:
    """Summary for a single IP address from Suricata logs."""

    ip: str
    events: int = 0
    alerts: int = 0
    dns_queries: int = 0
    distinct_ports: int = 0
    min_severity: Optional[int] = None
    cves: List[str] = field(default_factory=list)
    signatures: List[str] = field(default_factory=list)
    targets: List[str] = field(default_factory=list)
    top_domain: str = ""
    unique_subdomains: int = 0
    first_seen: str = ""
    last_seen: str = ""
    reasons: List[str] = field(default_factory=list)


@dataclass
class CveObservation:
    """CVE mentioned in Suricata alerts (exploitation attempt)."""

    cve: str
    alerts: int = 0
    attackers: List[str] = field(default_factory=list)
    hosts: List[str] = field(default_factory=list)
    min_severity: Optional[int] = None
    signatures: List[str] = field(default_factory=list)


@dataclass
class Threat:
    """Detected threat: suspicious IP or dangerous vulnerability."""

    id: str
    type: str                      # "ip" | "vulnerability"
    indicator: str                 # IP address or CVE identifier
    title: str
    reasons: List[str] = field(default_factory=list)
    events: int = 0                # number of related log events (frequency)
    alerts: int = 0
    ids_severity: Optional[int] = None   # highest Suricata alert priority (1 = highest)
    cvss: Optional[float] = None
    cves: List[str] = field(default_factory=list)
    related_ips: List[str] = field(default_factory=list)   # for IP — attack targets, for CVE — attackers
    hosts: List[str] = field(default_factory=list)          # affected internal hosts
    software: List[str] = field(default_factory=list)
    vt_malicious: Optional[int] = None
    vt_suspicious: Optional[int] = None
    vt_status: str = "n/a"
    sources: List[str] = field(default_factory=list)       # which sources provided data
    risk_score: float = 0.0
    risk_level: str = "low"
    risk_factors: Dict[str, float] = field(default_factory=dict)
    risk_contributions: Dict[str, float] = field(default_factory=dict)
    action: str = ""
    action_details: List[str] = field(default_factory=list)

    @property
    def level(self) -> str:
        return LEVEL.get(self.risk_level, self.risk_level)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["risk_level"] = self.level
        data["type_label"] = TYPE.get(self.type, self.type)
        return data
