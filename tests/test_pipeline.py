"""Pipeline end-to-end: correlation and reports."""

import json

from conftest import FakeNotifier, FakeResponse

import threat_monitor
from threatmon.pipeline import ThreatMonitor
from threatmon.sources.virustotal import VirusTotalClient
from threatmon.sources.vulners import VulnersClient

VT = {"45.155.205.233": 9, "195.54.160.149": 6, "185.220.101.47": 3, "80.82.77.139": 2}
CVSS = {"CVE-2021-44228": 10.0, "CVE-2021-41773": 7.5, "CVE-2021-42013": 9.8, "CVE-2014-0160": 7.5}


class RoutingSession:
    """Responds as VirusTotal and Vulners based on request address."""

    headers: dict = {}

    def __init__(self):
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append(url)
        if "virustotal.com" in url:
            ip = url.rsplit("/", 1)[1]
            return FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": {
                "malicious": VT.get(ip, 0), "suspicious": 1, "harmless": 60, "undetected": 25}}}})
        if url.endswith("/search/id/"):
            ids = kwargs["json"]["id"]
            return FakeResponse(200, {"result": "OK", "data": {"documents": {
                i: {"id": i, "cvss3": {"cvssV3": {"baseScore": CVSS[i[4:]]}}} for i in ids if i.startswith("NVD:")}}})
        return FakeResponse(402, {"result": "error", "data": {"error": "Not enough credits"}})


def test_correlated_run_with_api_data(settings):
    session = RoutingSession()
    vt = VirusTotalClient("k", session=session, min_interval=0, sleep=lambda _: None)
    vulners = VulnersClient("v", session=session, sleep=lambda _: None)
    notifier = FakeNotifier()
    monitor = ThreatMonitor(settings, vt_client=vt, vulners_client=vulners, notifier=notifier, out=lambda _: None)
    result = monitor.run_once()

    by_indicator = {t.indicator: t for t in result.threats}
    log4shell = by_indicator["45.155.205.233"]
    assert "suricata" in log4shell.sources and "virustotal" in log4shell.sources
    assert log4shell.risk_level in ("high", "critical") and log4shell.action
