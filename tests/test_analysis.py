"""Event analysis: suspicious IPs, port scan, end-to-end sample."""

from conftest import SAMPLE_LOG, alert, flow

from threatmon.analysis import analyze_events
from threatmon.config import Thresholds
from threatmon.sources.suricata import load_eve_log


def test_ip_flagged_only_above_alert_threshold():
    events = [alert("45.155.205.233") for _ in range(5)] + [alert("198.51.100.23") for _ in range(2)]
    result = analyze_events(events, Thresholds(alerts_per_ip=3))
    flagged = {a.ip for a in result.suspicious}
    assert flagged == {"45.155.205.233"}


def test_port_scan_detection():
    events = [flow("80.82.77.139", "10.0.0.20", port) for port in range(20, 32)]
    result = analyze_events(events, Thresholds(ports_per_ip=10))
    assert result.suspicious[0].ip == "80.82.77.139"
    assert "port scan" in result.suspicious[0].reasons[0]


def test_sample_log_analysis():
    result = analyze_events(load_eve_log(SAMPLE_LOG).events, Thresholds())
    assert len(result.suspicious) > 0
    assert len(result.cve_observations) > 0
