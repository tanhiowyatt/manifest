"""Source correlation (block A): threats are collected from logs, VirusTotal and Vulners.

* suspicious IP from Suricata logs  →  its VirusTotal reputation
  and CVSS of vulnerabilities it tried to exploit (Vulners);
* CVE from Suricata alerts  →  CVSS from Vulners, attacking IPs — from VirusTotal;
* software version from a banner in traffic  →  vulnerabilities for that version from Vulners.

Common attributes used to glue data together: IP address, CVE identifier,
and the address of the host where the software was observed.
"""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional

from .analysis import AnalysisResult
from .models import IpActivity, Threat
from .risk import RiskModel
from .sources.virustotal import IpReputation
from .sources.vulners import VulnInfo
from .utils import is_public_ip, normalize_cve, plural


def _add_source(threat: Threat, name: str) -> None:
    if name not in threat.sources:
        threat.sources.append(name)


def _vt_reason(rep: IpReputation, prefix: str = "VirusTotal") -> str:
    where = ", ".join(x for x in (rep.country, rep.as_owner) if x)
    tail = f" ({where})" if where else ""
    if rep.engines == 0:
        return f"{prefix}: no data on this address{tail}"
    return (f"{prefix}: malicious — {rep.malicious}, suspicious — {rep.suspicious} "
            f"from {rep.engines} engines{tail}")


def _ip_title(activity: IpActivity) -> str:
    if activity.cves:
        return "CVE exploitation attempts: " + ", ".join(activity.cves[:3])
    if "port scanning" in activity.reasons:
        return "Port scanning"
    if "DNS tunnel" in activity.reasons:
        return f"Anomalously frequent DNS queries (*.{activity.top_domain})"
    if activity.signatures:
        return activity.signatures[0]
    return "Suspicious network activity"


def _ip_threat(activity: IpActivity, vt: Dict[str, IpReputation],
               cve_info: Dict[str, VulnInfo]) -> Threat:
    threat = Threat(
        id="", type="ip", indicator=activity.ip, title=_ip_title(activity),
        reasons=list(activity.reasons), events=activity.events, alerts=activity.alerts,
        ids_severity=activity.min_severity, cves=list(activity.cves),
        related_ips=list(activity.targets),
        hosts=[ip for ip in activity.targets if not is_public_ip(ip)],
        sources=["suricata"],
    )
    rep = vt.get(activity.ip)
    if rep is not None:
        threat.vt_status = rep.status
        if rep.has_data:
            threat.vt_malicious, threat.vt_suspicious = rep.malicious, rep.suspicious
            threat.reasons.append(_vt_reason(rep))
            _add_source(threat, "virustotal")
    scores = [(cve_info[c].cvss, c) for c in activity.cves if c in cve_info and cve_info[c].cvss is not None]
    if scores:
        best, cve = max(scores)
        threat.cvss = best
        threat.reasons.append(f"highest CVSS of exploited vulnerabilities — {best:.1f} ({cve}, Vulners)")
        _add_source(threat, "vulners")
    return threat


def _worst_reputation(ips: Iterable[str], vt: Dict[str, IpReputation]) -> Optional[IpReputation]:
    reps = [vt[ip] for ip in ips if ip in vt and vt[ip].has_data]
    if not reps:
        return None
    return max(reps, key=lambda r: (r.malicious, r.suspicious))


def build_threats(analysis: AnalysisResult, vt: Dict[str, IpReputation],
                  cve_info: Dict[str, VulnInfo], audit: Dict[str, List[VulnInfo]],
                  cvss_threshold: float) -> List[Threat]:
    """Builds a list of threats (without risk scoring)."""
    threats: List[Threat] = [_ip_threat(a, vt, cve_info) for a in analysis.suspicious]

    software_by_host: Dict[str, List[str]] = {}
    for item in analysis.software:
        software_by_host.setdefault(item.host, []).append(item.label)

    vulns: Dict[str, Threat] = {}

    # 1. CVEs that were attempted to be exploited (visible in Suricata alerts).
    for cve, obs in analysis.cve_observations.items():
        info = cve_info.get(cve)
        cvss = info.cvss if info else None
        if cvss is not None and cvss < cvss_threshold:
            continue  # not dangerous by CVSS threshold — only counted in IP threat
        threat = Threat(
            id="", type="vulnerability", indicator=cve,
            title=(info.title if info and info.title else f"Vulnerability {cve}"),
            events=obs.alerts, alerts=obs.alerts, ids_severity=obs.min_severity, cvss=cvss,
            cves=[cve], related_ips=list(obs.attackers), hosts=list(obs.hosts),
            software=sorted({label for host in obs.hosts for label in software_by_host.get(host, [])}),
            sources=["suricata"],
        )
        attempts = plural(obs.alerts, ("attempt", "attempts", "attempts"))
        source = "from one address" if len(obs.attackers) == 1 else "from addresses"
        threat.reasons.append(f"{obs.alerts} {attempts} exploitation in traffic {source} "
                              + ", ".join(obs.attackers[:5]))
        if cvss is not None:
            threat.reasons.append(f"CVSS {cvss:.1f} per Vulners (threshold {cvss_threshold:g})")
            _add_source(threat, "vulners")
        else:
            threat.reasons.append("CVSS unknown: Vulners unavailable or returned no data")
        worst = _worst_reputation(obs.attackers, vt)
        if worst is not None:
            threat.vt_malicious, threat.vt_suspicious = worst.malicious, worst.suspicious
            threat.vt_status = worst.status
            threat.reasons.append(_vt_reason(worst, prefix=f"attacker {worst.ip} in VirusTotal"))
            _add_source(threat, "virustotal")
        if threat.software:
            threat.reasons.append("vulnerable software observed on the attacked host: " + ", ".join(threat.software))
        vulns[cve] = threat

    threats.extend(vulns.values())

    # 2. Vulnerable software versions observed in traffic (Vulners audit/software):
    #    one threat per "host + software version" pair, CVSS — the greatest of found ones.
    for item in analysis.software:
        dangerous = [v for v in audit.get(item.key, []) if v.cvss is not None and v.cvss >= cvss_threshold]
        if not dangerous:
            continue
        dangerous.sort(key=lambda v: v.cvss or 0.0, reverse=True)
        cves: List[str] = []
        for vuln in dangerous:
            own_id = normalize_cve(vuln.id)
            ids = [own_id] if own_id else list(vuln.cvelist)  # CVE bulletins have them in cvelist
            for cve in ids or [vuln.id]:
                if cve not in cves:
                    cves.append(cve)
        seen_in_traffic = [cve for cve in cves if cve in analysis.cve_observations]
        threat = Threat(
            id="", type="vulnerability", indicator=f"{item.label} ({item.host})",
            title=f"Vulnerable version {item.label}: {len(dangerous)} vulns with CVSS >= {cvss_threshold:g}",
            cvss=dangerous[0].cvss, cves=cves, hosts=[item.host] if item.host else [],
            software=[item.label], sources=["suricata", "vulners"],
        )
        threat.reasons.append(f"banner «{item.banner}» observed on host {item.host} (Suricata)")
        top = ", ".join(f"{(normalize_cve(v.id) or v.id)} ({v.cvss:.1f})" for v in dangerous[:4])
        threat.reasons.append(f"Vulners: {top}" + (" and more" if len(dangerous) > 4 else ""))
        if seen_in_traffic:
            threat.reasons.append("exploitation already observed in traffic: " + ", ".join(seen_in_traffic))
        threats.append(threat)
    return threats


def rank_threats(threats: List[Threat], model: RiskModel) -> List[Threat]:
    """Assesses risk, sorts threats by descending risk and assigns numbers T-01, T-02…"""
    for threat in threats:
        model.assess(threat)
    threats.sort(key=lambda t: (-t.risk_score, t.type, t.indicator))
    width = max(2, len(str(len(threats))))
    for number, threat in enumerate(threats, start=1):
        threat.id = f"T-{number:0{width}d}"
    return threats
