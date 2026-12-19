"""Stage 2 — Suricata event analysis with pandas.

What we look for:

* suspicious IPs: many alerts, frequent DNS queries (sign of a DNS tunnel),
  accesses to many ports (port scanning), CVE exploitation attempts;
* CVEs mentioned in signatures and alert metadata;
* software versions on internal hosts — from HTTP server and SSH banners.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

import pandas as pd

from .config import Thresholds
from .models import CveObservation, IpActivity, SoftwareItem
from .utils import find_cves, is_public_ip, plural

FRAME_COLUMNS = [
    "timestamp", "event_type", "src_ip", "dest_ip", "dest_port",
    "actor_ip", "victim_ip", "signature", "severity", "cves", "dns_query",
]

# Banner -> (regular expression, vendor and product in CPE terms, name).
SOFTWARE_PATTERNS = (
    (re.compile(r"Apache/(\d+\.\d+\.\d+)", re.I), "apache", "http_server", "Apache httpd"),
    (re.compile(r"nginx/(\d+\.\d+\.\d+)", re.I), "nginx", "nginx", "nginx"),
    (re.compile(r"OpenSSH_(\d+\.\d+)(p\d+)?", re.I), "openbsd", "openssh", "OpenSSH"),
    (re.compile(r"PHP/(\d+\.\d+\.\d+)", re.I), "php", "php", "PHP"),
    (re.compile(r"Microsoft-IIS/(\d+\.\d+)", re.I), "microsoft", "internet_information_services", "Microsoft IIS"),
    (re.compile(r"OpenSSL/(\d+\.\d+\.\d+[a-z]?)", re.I), "openssl", "openssl", "OpenSSL"),
)


@dataclass
class AnalysisResult:
    total_events: int = 0
    event_types: Dict[str, int] = field(default_factory=dict)
    activity: Dict[str, IpActivity] = field(default_factory=dict)
    suspicious: List[IpActivity] = field(default_factory=list)
    cve_observations: Dict[str, CveObservation] = field(default_factory=dict)
    software: List[SoftwareItem] = field(default_factory=list)


def _int_or_none(value: Any) -> Optional[int]:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number


def _dns_query_name(event: Dict[str, Any]) -> Optional[str]:
    """Client name from a DNS query. We don't count server responses to avoid double-counting."""
    dns = event.get("dns")
    if not isinstance(dns, dict):
        return None
    kind = str(dns.get("type") or "query").lower()
    if kind not in ("query", "request"):
        return None
    name = dns.get("rrname") or dns.get("query")
    queries = dns.get("queries")
    if not name and isinstance(queries, list) and queries and isinstance(queries[0], dict):
        name = queries[0].get("rrname")  # EVE DNS v3 format (Suricata 8)
    return str(name).rstrip(".").lower() if name else None


def alert_cves(alert: Dict[str, Any]) -> List[str]:
    """CVEs from signature text and from metadata.cve (Suricata writes them as CVE_2021_44228)."""
    texts: List[Any] = [alert.get("signature")]
    metadata = alert.get("metadata")
    if isinstance(metadata, dict):
        for key in ("cve", "cve_id", "cves"):
            value = metadata.get(key)
            if isinstance(value, list):
                texts.extend(value)
            elif value:
                texts.append(value)
    return find_cves(texts)


def actor_and_victim(event_type: str, src: str, dest: str) -> Tuple[str, str]:
    """Whose activity this is. For an alert on an outbound connection to an external address
    (e.g. a response from a vulnerable server to a scanner, or C2 communication),
    the "actor" is the external address."""
    if event_type == "alert" and not is_public_ip(src) and is_public_ip(dest):
        return dest, src
    return src, dest


def build_frame(events: Iterable[Dict[str, Any]]) -> pd.DataFrame:
    rows = []
    for event in events:
        event_type = str(event.get("event_type") or "")
        src = str(event.get("src_ip") or "")
        dest = str(event.get("dest_ip") or "")
        actor, victim = actor_and_victim(event_type, src, dest)
        alert = event.get("alert") if isinstance(event.get("alert"), dict) else {}
        is_alert = event_type == "alert"
        rows.append({
            "timestamp": str(event.get("timestamp") or ""),
            "event_type": event_type,
            "src_ip": src,
            "dest_ip": dest,
            "dest_port": _int_or_none(event.get("dest_port")),
            "actor_ip": actor,
            "victim_ip": victim,
            "signature": str(alert.get("signature") or "") if is_alert else "",
            "severity": _int_or_none(alert.get("severity")) if is_alert else None,
            "cves": tuple(alert_cves(alert)) if is_alert else (),
            "dns_query": _dns_query_name(event) if event_type == "dns" else None,
        })
    return pd.DataFrame(rows, columns=FRAME_COLUMNS)


def _base_domain(name: str) -> str:
    labels = [part for part in name.split(".") if part]
    return ".".join(labels[-2:]) if len(labels) >= 2 else name


def summarize_ips(df: pd.DataFrame) -> Dict[str, IpActivity]:
    """Aggregates events by IP: number of events, alerts, DNS queries, ports, CVEs."""
    df = df[df["actor_ip"] != ""]
    if df.empty:
        return {}
    events = df.groupby("actor_ip").size()
    alerts_df = df[df["event_type"] == "alert"]
    alerts = alerts_df.groupby("actor_ip").size()
    min_severity = alerts_df.groupby("actor_ip")["severity"].min()
    dns_df = df[df["dns_query"].notna()]
    dns = dns_df.groupby("actor_ip").size()
    ports_df = df[df["event_type"].isin(["flow", "alert"])
                  & (df["actor_ip"] == df["src_ip"])
                  & df["dest_port"].notna()]
    ports = ports_df.groupby("actor_ip")["dest_port"].nunique()
    seen = df.groupby("actor_ip")["timestamp"].agg(["min", "max"])

    activity: Dict[str, IpActivity] = {}
    for ip, count in events.sort_values(ascending=False).items():
        ip_alerts = alerts_df[alerts_df["actor_ip"] == ip]
        cves: List[str] = []
        for row_cves in ip_alerts["cves"]:
            cves.extend(c for c in row_cves if c not in cves)
        severity = min_severity.get(ip)
        item = IpActivity(
            ip=str(ip),
            events=int(count),
            alerts=int(alerts.get(ip, 0)),
            dns_queries=int(dns.get(ip, 0)),
            distinct_ports=int(ports.get(ip, 0)),
            min_severity=None if severity is None or pd.isna(severity) else int(severity),
            cves=cves,
            signatures=[s for s in ip_alerts["signature"].value_counts().head(3).index if s],
            targets=[t for t in df.loc[df["actor_ip"] == ip, "victim_ip"].value_counts().head(5).index if t],
            first_seen=str(seen.loc[ip, "min"]),
            last_seen=str(seen.loc[ip, "max"]),
        )
        names = dns_df.loc[dns_df["actor_ip"] == ip, "dns_query"]
        if not names.empty:
            bases = names.map(_base_domain)
            top = bases.value_counts().index[0]
            item.top_domain = str(top)
            item.unique_subdomains = int(names[bases == top].nunique())
        activity[item.ip] = item
    return activity


def detect_suspicious(activity: Dict[str, IpActivity], thresholds: Thresholds) -> List[IpActivity]:
    """An IP is suspicious if at least one rule triggered; reasons are stored in reasons."""
    suspicious: List[IpActivity] = []
    for item in activity.values():
        reasons: List[str] = []
        if item.alerts >= thresholds.alerts_per_ip:
            word = plural(item.alerts, ("alert", "alerts", "alerts"))
            reasons.append(f"{item.alerts} {word} Suricata (threshold {thresholds.alerts_per_ip})")
        if item.dns_queries >= thresholds.dns_queries_per_ip:
            extra = ""
            if item.top_domain:
                sub = plural(item.unique_subdomains, ("different subdomain", "different subdomains", "different subdomains"))
                extra = f", {item.unique_subdomains} {sub} *.{item.top_domain}"
            word = plural(item.dns_queries, ("DNS query", "DNS queries", "DNS queries"))
            reasons.append(f"{item.dns_queries} {word} (threshold {thresholds.dns_queries_per_ip}){extra} "
                           "— possible DNS tunnel")
        if item.distinct_ports >= thresholds.ports_per_ip:
            reasons.append(f"accesses to {item.distinct_ports} different ports (threshold {thresholds.ports_per_ip}) "
                           "— port scanning")
        if item.cves:
            reasons.append("CVE exploitation attempts: " + ", ".join(item.cves))
        if reasons:
            item.reasons = reasons
            suspicious.append(item)
    suspicious.sort(key=lambda a: (a.events, a.alerts), reverse=True)
    return suspicious


def observe_cves(df: pd.DataFrame) -> Dict[str, CveObservation]:
    """Which CVEs were attempted to be exploited, by whom and against which hosts."""
    observations: Dict[str, CveObservation] = {}
    alerts = df[(df["event_type"] == "alert") & (df["cves"].map(len) > 0)]
    for row in alerts.itertuples(index=False):
        for cve in row.cves:
            obs = observations.setdefault(cve, CveObservation(cve=cve))
            obs.alerts += 1
            if row.actor_ip and row.actor_ip not in obs.attackers:
                obs.attackers.append(row.actor_ip)
            if row.victim_ip and row.victim_ip not in obs.hosts:
                obs.hosts.append(row.victim_ip)
            if row.severity is not None and not pd.isna(row.severity):
                severity = int(row.severity)
                obs.min_severity = severity if obs.min_severity is None else min(obs.min_severity, severity)
            if row.signature and row.signature not in obs.signatures:
                obs.signatures.append(row.signature)
    return observations


def parse_banner(banner: str, host: str) -> List[SoftwareItem]:
    items: List[SoftwareItem] = []
    for regex, vendor, product, name in SOFTWARE_PATTERNS:
        match = regex.search(banner)
        if not match:
            continue
        version = match.group(1)
        update = match.group(2) if regex.groups >= 2 and match.group(2) else ""
        items.append(SoftwareItem(host=host, vendor=vendor, product=product, version=version,
                                  update=update, label=f"{name} {version}{update}",
                                  banner=" ".join(banner.split())[:120]))
    return items


def _http_banners(http: Dict[str, Any]) -> List[str]:
    banners = [str(http[key]) for key in ("server", "x_powered_by") if http.get(key)]
    for header in http.get("response_headers") or []:
        if (isinstance(header, dict) and header.get("value")
                and str(header.get("name", "")).lower() in ("server", "x-powered-by")):
            banners.append(str(header["value"]))
    return banners


def detect_software(events: Iterable[Dict[str, Any]]) -> List[SoftwareItem]:
    """Software versions on servers from HTTP headers Server/X-Powered-By and SSH banners."""
    found: Dict[Tuple[str, str], SoftwareItem] = {}
    for event in events:
        event_type = event.get("event_type")
        host = str(event.get("dest_ip") or "")
        banners: List[str] = []
        if event_type == "http" and isinstance(event.get("http"), dict):
            banners = _http_banners(event["http"])
        elif event_type == "ssh" and isinstance(event.get("ssh"), dict):
            server = event["ssh"].get("server")
            if isinstance(server, dict) and server.get("software_version"):
                banners = [str(server["software_version"])]
        for banner in banners:
            for item in parse_banner(banner, host):
                found.setdefault((host, item.key), item)
    return list(found.values())


def _filter_events_by_date(
    events: List[Dict[str, Any]],
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Filter events by timestamp within [date_from, date_to] (YYYY-MM-DD, inclusive)."""
    if not date_from and not date_to:
        return events
    try:
        start = datetime.fromisoformat(date_from).replace(tzinfo=timezone.utc) if date_from else None
        end_exclusive = (
            datetime.fromisoformat(date_to) + timedelta(days=1)
        ).replace(tzinfo=timezone.utc) if date_to else None
    except ValueError:
        return events
    filtered: List[Dict[str, Any]] = []
    for event in events:
        ts_str = event.get("timestamp", "")
        if not ts_str:
            continue
        try:
            ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            continue
        if start and ts < start:
            continue
        if end_exclusive and ts >= end_exclusive:
            continue
        filtered.append(event)
    return filtered


def analyze_events(
    events: List[Dict[str, Any]],
    thresholds: Thresholds,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
) -> AnalysisResult:
    if not events:
        return AnalysisResult()
    events = _filter_events_by_date(events, date_from, date_to)
    if not events:
        return AnalysisResult()
    df = build_frame(events)
    activity = summarize_ips(df)
    return AnalysisResult(
        total_events=len(df),
        event_types={str(k): int(v) for k, v in Counter(df["event_type"]).most_common()},
        activity=activity,
        suspicious=detect_suspicious(activity, thresholds),
        cve_observations=observe_cves(df),
        software=detect_software(events),
    )
