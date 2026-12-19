#!/usr/bin/env python3
"""Auto-generate Suricata EVE JSON log entries — both normal and malicious.

By default runs in automatic mode on startup: generates alerts at a
configurable rate and writes them to the log file.

ENV configuration:
    AUTO_ALERTS_ENABLED     — enable/disable automatic generation on startup (default: true)
    AUTO_ALERTS_RATE        — alerts per minute (default: 3)
    AUTO_ALERTS_LOG_FILE    — log file path (default: data/sample_logs/suricata_eve.json)
    COMBAT_MODE             — if true, generate alerts but do NOT write to log file (default: false)
    AUTO_ALERTS_NO_APPEND   — if true, overwrite instead of append (default: false)

Usage:
    # Automatic mode on startup (3 alerts/min, runs until Ctrl+C)
    python tools/generate_suricata_logs.py --auto

    # Single mode — exactly 1 alert with current time, appended to the log file
    python tools/generate_suricata_logs.py --single

    # Batch mode (existing behaviour)
    python tools/generate_suricata_logs.py --count 100

    # Disable auto-generation entirely
    AUTO_ALERTS_ENABLED=false python tools/generate_suricata_logs.py --auto

    # Combat mode — alerts generated but not written to log file
    COMBAT_MODE=true python tools/generate_suricata_logs.py --auto
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Ensure project root is on sys.path so threatmon package can be imported
# when this script is run directly as `python tools/generate_suricata_logs.py`.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DEFAULT_LOG = Path("data/sample_logs/suricata_eve.json")

INTERNAL_IPS = ["10.0.0.5", "10.0.0.15", "10.0.0.20", "10.0.0.30", "192.168.1.10"]
EXTERNAL_IPS = [
    "45.155.205.233",   # malicious (existing in sample)
    "195.54.160.149",   # malicious (existing in sample)
    "80.82.77.139",     # malicious (existing in sample)
    "140.82.121.4",     # github.com (benign)
    "1.1.1.1",          # cloudflare (benign)
    "8.8.8.8",          # google dns (benign)
    "52.217.0.0",       # azure (benign)
    "35.186.0.0",       # gcp (benign)
] + [f"203.0.113.{i}" for i in range(1, 101)] \
  + [f"198.51.100.{i}" for i in range(1, 101)] \
  + [f"192.0.2.{i}" for i in range(1, 101)]  # +300 test-range IPs (308 total)

BENIGN_DOMAINS = ["github.com", "google.com", "cloudflare.com", "microsoft.com", "apple.com"]
MALICIOUS_DOMAINS = ["evil-c2.example", "xn--p8yaaa.example", "random-1a2b3c.example", "pastebin.example"]

CVE_SIGNATURES = [
    ("ET EXPLOIT Apache log4j RCE Attempt (http ldap) (CVE-2021-44228)", "CVE_2021_44228", 1),
    ("ET EXPLOIT Spring4Shell RCE Attempt (CVE-2022-22965)", "CVE_2022_22965", 1),
    ("ET EXPLOIT Microsoft Exchange ProxyLogon (CVE-2021-26855)", "CVE_2021_26855", 1),
    ("ET EXPLOIT Atlassian Confluence RCE (CVE-2021-26084)", "CVE_2021_26084", 1),
    ("ET EXPLOIT VMware vCenter RCE (CVE-2021-21974)", "CVE_2021_21974", 1),
    ("ET EXPLOIT PrintNightmare (CVE-2021-1675)", "CVE_2021_1675", 2),
    ("ET EXPLOIT ZeroLogon (CVE-2020-1472)", "CVE_2020_1472", 1),
    ("ET EXPLOIT WannaCry SMBv1 (CVE-2017-0144)", "CVE_2017_0144", 1),
]

MALICIOUS_SIGNATURES = [
    ("ET TROJAN Likely Bot Nick in IRC (USA +..)", None, 2),
    ("ET POLICY PE EXE or DLL Windows file download HTTP", None, 3),
    ("ET POLICY Outdated SSL / TLS Version Detected", None, 3),
    ("ET SCAN Suspicious DNS query to .example domain", None, 2),
    ("ET TROJAN Possible C2 Beaconing - Long Connection", None, 1),
    ("ET BRUTEFORCE Repeated SSH login attempts", None, 2),
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _random_flow_id() -> int:
    return random.randint(10**15, 10**16 - 1)


def _random_timestamp(start: datetime) -> str:
    delta = timedelta(seconds=random.randint(0, 3600))
    ts = start + delta
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}+0300"


def _make_event(
    ts: str,
    event_type: str,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    proto: str,
    flow_id: int,
    extra: dict,
) -> dict:
    event = {
        "timestamp": ts,
        "flow_id": flow_id,
        "in_iface": "eth0",
        "event_type": event_type,
        "src_ip": src_ip,
        "src_port": src_port,
        "dest_ip": dst_ip,
        "dest_port": dst_port,
        "proto": proto,
    }
    event.update(extra)
    return event


def _make_benign_dns(ts: str, flow_id: int, src: str, dst: str) -> dict:
    domain = random.choice(BENIGN_DOMAINS)
    return _make_event(
        ts, "dns", src, dst, random.randint(49152, 65535), 53, "UDP", flow_id,
        {"dns": {"type": "query", "id": random.randint(1000, 65535), "rrname": domain, "rrtype": "A", "tx_id": 0}},
    )


def _make_benign_tls(ts: str, flow_id: int, src: str, dst: str) -> dict:
    return _make_event(
        ts, "tls", src, dst, random.randint(49152, 65535), 443, "TCP", flow_id,
        {"tls": {"sni": random.choice(BENIGN_DOMAINS), "version": "TLS 1.3"}},
    )


def _make_benign_http(ts: str, flow_id: int, src: str, dst: str) -> dict:
    return _make_event(
        ts, "http", src, dst, random.randint(49152, 65535), 80, "TCP", flow_id,
        {"http": {"hostname": random.choice(BENIGN_DOMAINS), "url": "/index.html", "http_method": "GET", "status": 200, "length": 4096}},
    )


def _make_benign_flow(ts: str, flow_id: int, src: str, dst: str) -> dict:
    return _make_event(
        ts, "flow", src, dst, random.randint(1024, 65535), random.choice([80, 443, 22, 53]), "TCP", flow_id,
        {"flow": {"pkts_toserver": random.randint(1, 50), "pkts_toclient": random.randint(1, 50), "bytes_toserver": random.randint(100, 10000), "bytes_toclient": random.randint(100, 50000)}},
    )


def _make_malicious_alert(ts: str, flow_id: int, src: str, dst: str) -> dict:
    sig, cve, severity = random.choice(CVE_SIGNATURES)
    alert = {
        "action": "allowed",
        "gid": 1,
        "signature_id": random.randint(2000000, 2999999),
        "rev": random.randint(1, 5),
        "signature": sig,
        "category": "Attempted Administrator Privilege Gain",
        "severity": severity,
    }
    if cve:
        alert["metadata"] = {"cve": [cve], "signature_severity": ["Major"]}
    return _make_event(
        ts, "alert", src, dst, random.randint(49152, 65535), random.choice([80, 443, 8080, 445, 22]), "TCP", flow_id,
        {"app_proto": "http", "alert": alert},
    )


def _make_malicious_sig(ts: str, flow_id: int, src: str, dst: str) -> dict:
    sig, _, severity = random.choice(MALICIOUS_SIGNATURES)
    alert = {
        "action": "allowed",
        "gid": 1,
        "signature_id": random.randint(2000000, 2999999),
        "rev": random.randint(1, 5),
        "signature": sig,
        "category": "A Network Trojan was Detected",
        "severity": severity,
    }
    return _make_event(
        ts, "alert", src, dst, random.randint(49152, 65535), random.choice([80, 443, 8080, 445, 22]), "TCP", flow_id,
        {"app_proto": "http", "alert": alert},
    )


def _make_malicious_dns(ts: str, flow_id: int, src: str, dst: str) -> dict:
    domain = random.choice(MALICIOUS_DOMAINS)
    return _make_event(
        ts, "dns", src, dst, random.randint(49152, 65535), 53, "UDP", flow_id,
        {"dns": {"type": "query", "id": random.randint(1000, 65535), "rrname": domain, "rrtype": "A", "tx_id": 0}},
    )


def _make_brute_force_alerts(ts: str, flow_id: int, src: str, dst: str, count: int = 5) -> list[dict]:
    events = []
    for i in range(count):
        alert = {
            "action": "allowed",
            "gid": 1,
            "signature_id": 2018219,
            "rev": 2,
            "signature": "ET BRUTEFORCE Repeated SSH login attempts",
            "category": "Attempted Administrator Privilege Gain",
            "severity": 2,
        }
        events.append(_make_event(
            ts, "alert", src, dst, random.randint(49152, 65535), 22, "TCP", flow_id + i,
            {"app_proto": "ssh", "alert": alert},
        ))
    return events


def generate_events(count: int, start: datetime) -> list[dict]:
    """Generate `count` mixed benign + malicious Suricata EVE events."""
    events: list[dict] = []
    benign_weight = 0.55  # ~55% benign, 45% malicious

    for _ in range(count):
        ts = _random_timestamp(start)
        flow_id = _random_flow_id()
        src = random.choice(INTERNAL_IPS)
        dst = random.choice(EXTERNAL_IPS + INTERNAL_IPS)

        if random.random() < benign_weight:
            kind = random.choice(["dns", "tls", "http", "flow"])
            if kind == "dns":
                events.append(_make_benign_dns(ts, flow_id, src, dst))
            elif kind == "tls":
                events.append(_make_benign_tls(ts, flow_id, src, dst))
            elif kind == "http":
                events.append(_make_benign_http(ts, flow_id, src, dst))
            else:
                events.append(_make_benign_flow(ts, flow_id, src, dst))
        else:
            kind = random.choice(["alert_cve", "alert_sig", "alert_dns", "bruteforce"])
            if kind == "alert_cve":
                events.append(_make_malicious_alert(ts, flow_id, src, dst))
            elif kind == "alert_sig":
                events.append(_make_malicious_sig(ts, flow_id, src, dst))
            elif kind == "alert_dns":
                events.append(_make_malicious_dns(ts, flow_id, src, dst))
            else:
                events.extend(_make_brute_force_alerts(ts, flow_id, src, dst))

    events.sort(key=lambda e: e["timestamp"])
    return events


def generate_single_alert(ts: str, flow_id: int) -> dict:
    """Generate a single malicious alert event for timed auto-mode."""
    kind = random.choice(["alert_cve", "alert_sig", "alert_dns", "bruteforce"])
    src = random.choice(INTERNAL_IPS)
    dst = random.choice(EXTERNAL_IPS + INTERNAL_IPS)

    if kind == "alert_cve":
        return _make_malicious_alert(ts, flow_id, src, dst)
    elif kind == "alert_sig":
        return _make_malicious_sig(ts, flow_id, src, dst)
    elif kind == "alert_dns":
        return _make_malicious_dns(ts, flow_id, src, dst)
    else:
        return _make_brute_force_alerts(ts, flow_id, src, dst, count=1)[0]


def run_auto_mode() -> int:
    """Run automatic alert generation: N alerts per minute, indefinitely.

    Reads configuration from ENV variables. Writes each alert to the log file
    immediately unless COMBAT_MODE is set. Press Ctrl+C to stop.
    """
    enabled = os.getenv("AUTO_ALERTS_ENABLED", "true").lower() in ("1", "true", "yes", "on")
    if not enabled:
        print("Auto-alert generation disabled via AUTO_ALERTS_ENABLED")
        return 0

    rate = int(os.getenv("AUTO_ALERTS_RATE", "3"))          # alerts per minute
    log_file = Path(os.getenv("AUTO_ALERTS_LOG_FILE", str(DEFAULT_LOG)))
    combat_mode = os.getenv("COMBAT_MODE", "false").lower() in ("1", "true", "yes", "on")
    no_append = os.getenv("AUTO_ALERTS_NO_APPEND", "false").lower() in ("1", "true", "yes", "on")

    interval_sec = 60.0 / rate

    if not log_file.is_absolute():
        log_file = Path.cwd() / log_file

    print(f"Auto-alert generation: {rate} alerts/min, running until stopped (Ctrl+C)")
    print(f"Combat mode: {combat_mode}")
    if not combat_mode:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        mode = "w" if no_append else ("a" if log_file.exists() else "w")
        print(f"Log file: {log_file} (mode: {mode})")

    start_ts = datetime.now(timezone(timedelta(hours=3)))
    flow_id = _random_flow_id()

    count = 0
    f = None
    if not combat_mode:
        f = open(log_file, mode, encoding="utf-8")

    try:
        while True:
            count += 1
            ts = start_ts + timedelta(seconds=count * interval_sec)
            ts_str = ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}+0300"

            alert = generate_single_alert(ts_str, flow_id + count)

            if f is not None:
                f.write(json.dumps(alert, ensure_ascii=False, separators=(",", ":")) + "\n")
                f.flush()

            sig = alert.get("alert", {}).get("signature", "N/A")
            print(f"[{ts_str}] Alert {count}: {sig[:60]}")

            time.sleep(interval_sec)
    except KeyboardInterrupt:
        print(f"\nAuto-alert generation stopped by user: {count} alerts generated total")
    finally:
        if f is not None:
            f.close()

    return 0


def run_single_mode(log_path: Path) -> int:
    """Generate exactly 1 alert with the current time and append it to the log file.

    Does not use generate_events() (which is random and batch-oriented). Writes a
    single JSON line (append, never overwrite) and prints one line to stdout.
    """
    if not log_path.is_absolute():
        log_path = Path.cwd() / log_path

    log_path.parent.mkdir(parents=True, exist_ok=True)

    now = datetime.now(timezone(timedelta(hours=3)))
    ts_str = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}+0300"
    flow_id = _random_flow_id()

    alert = generate_single_alert(ts_str, flow_id)

    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(alert, ensure_ascii=False, separators=(",", ":")) + "\n")

    sig = alert.get("alert", {}).get("signature", "N/A")
    print(f"[{ts_str}] Single alert: {sig[:60]}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Suricata EVE log entries (benign + malicious).")
    parser.add_argument("--auto", action="store_true", help="run automatic timed alert generation (ENV-configured)")
    parser.add_argument("--single", action="store_true", help="generate exactly 1 alert with current time and append it to the log file")
    parser.add_argument("--count", type=int, default=50, help="number of events to generate (default: 50)")
    parser.add_argument("--log", type=Path, default=DEFAULT_LOG, help="target Suricata EVE log file path")
    parser.add_argument("--no-append", action="store_true", help="overwrite the log file instead of appending")
    args = parser.parse_args()

    if args.auto:
        return run_auto_mode()

    if args.single:
        return run_single_mode(args.log)

    log_path: Path = args.log
    if not log_path.is_absolute():
        log_path = Path.cwd() / log_path

    log_path.parent.mkdir(parents=True, exist_ok=True)

    start = datetime(2026, 12, 16, 9, 0, 0, tzinfo=timezone(timedelta(hours=3)))
    events = generate_events(args.count, start)

    mode = "w" if args.no_append else ("a" if log_path.exists() else "w")
    with open(log_path, mode, encoding="utf-8") as f:
        for event in events:
            f.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")

    action = "appended to" if mode == "a" else "written to"
    print(f"Generated {len(events)} Suricata EVE events ({action} {log_path})")
    benign = sum(1 for e in events if e["event_type"] != "alert")
    alerts = sum(1 for e in events if e["event_type"] == "alert")
    print(f"  Benign events: {benign}")
    print(f"  Alert events:  {alerts}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
