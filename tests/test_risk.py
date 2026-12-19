"""Risk formula and levels (block A)."""

import pytest

from threatmon.models import Threat
from threatmon.risk import RiskModel


def test_score_matches_formula_from_readme():
    model = RiskModel()
    # CVSS 7.5, VirusTotal 2 malicious + 1 suspicious, 10 events, alert priority 2
    factors = model.factors(cvss=7.5, vt_malicious=2, vt_suspicious=1, events=10, ids_severity=2)
    score, contributions = model.score(factors)
    expected = 100 * (0.35 * 0.75 + 0.30 * (2.5 / 5) + 0.20 * (10 / 20) + 0.15 * (2 / 3))  # = 61.25
    assert score == pytest.approx(expected, abs=0.1)  # score rounded to tenths
    assert sum(contributions.values()) == pytest.approx(score, abs=0.2)


def test_assess_fills_threat_fields():
    threat = Threat(id="", type="ip", indicator="45.155.205.233", title="test",
                    events=16, cvss=10.0, vt_malicious=9, vt_suspicious=1, ids_severity=1)
    RiskModel().assess(threat)
    assert threat.risk_level == "critical"
    assert 90 <= threat.risk_score <= 100
    assert set(threat.risk_contributions) == {"cvss", "virustotal", "frequency", "ids_severity"}
