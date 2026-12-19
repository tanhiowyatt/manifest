"""Threat risk assessment (block A).

    risk = 100 × (w_cvss·C + w_vt·V + w_freq·F + w_ids·S) / (w_cvss + w_vt + w_freq + w_ids)

Each factor is normalized to the 0..1 range:

* C — CVSS / 10 (largest CVSS of related vulnerabilities per Vulners);
* V — (malicious + 0.5·suspicious) / 5 per VirusTotal (5+ engines = 1);
* F — number of related Suricata log events / 20 (20+ events = 1);
* S — Suricata alert priority: 1 → 1.0; 2 → 0.67; 3 → 0.33; no alerts → 0.

Levels: critical ≥ 70, high ≥ 45, medium ≥ 20, otherwise low. Weights, saturation
points and level boundaries are set in config/config.json (section "risk").
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple

from .config import RISK_FACTORS, RiskSettings
from .models import LEVEL, Threat
from .utils import clamp

FACTOR = {
    "cvss": "CVSS vulnerability (Vulners)",
    "virustotal": "antivirus detections (VirusTotal)",
    "frequency": "event frequency in logs (Suricata)",
    "ids_severity": "IDS alert priority (Suricata)",
}


@dataclass
class RiskModel:
    weights: Dict[str, float] = field(default_factory=lambda: dict(RiskSettings().weights))
    vt_detections_for_max: float = 5.0
    events_for_max: float = 20.0
    levels: Dict[str, float] = field(default_factory=lambda: dict(RiskSettings().levels))

    @classmethod
    def from_settings(cls, settings: RiskSettings) -> "RiskModel":
        return cls(dict(settings.weights), float(settings.vt_detections_for_max),
                   float(settings.events_for_max), dict(settings.levels))

    def factors(self, *, cvss: Optional[float] = None, vt_malicious: Optional[int] = None,
                vt_suspicious: Optional[int] = None, events: int = 0,
                ids_severity: Optional[int] = None) -> Dict[str, float]:
        """Normalized factor values (0..1). No data — factor is 0."""
        detections = (vt_malicious or 0) + 0.5 * (vt_suspicious or 0)
        return {
            "cvss": clamp((cvss or 0.0) / 10.0),
            "virustotal": clamp(detections / self.vt_detections_for_max),
            "frequency": clamp((events or 0) / self.events_for_max),
            "ids_severity": clamp((4 - ids_severity) / 3.0) if ids_severity else 0.0,
        }

    def score(self, factors: Dict[str, float]) -> Tuple[float, Dict[str, float]]:
        """Final score 0..100 and each factor's contribution in points."""
        total_weight = sum(self.weights.get(name, 0.0) for name in RISK_FACTORS)
        exact = {name: 100.0 * self.weights.get(name, 0.0) * factors.get(name, 0.0) / total_weight
                 for name in RISK_FACTORS}
        return round(sum(exact.values()), 1), {name: round(value, 1) for name, value in exact.items()}

    def level(self, score: float) -> str:
        if score >= self.levels["critical"]:
            return "critical"
        if score >= self.levels["high"]:
            return "high"
        if score >= self.levels["medium"]:
            return "medium"
        return "low"

    def assess(self, threat: Threat) -> Threat:
        """Fills threat risk_score, risk_level, factors and their contributions."""
        factors = self.factors(cvss=threat.cvss, vt_malicious=threat.vt_malicious,
                               vt_suspicious=threat.vt_suspicious, events=threat.events,
                               ids_severity=threat.ids_severity)
        threat.risk_score, threat.risk_contributions = self.score(factors)
        threat.risk_factors = {name: round(value, 3) for name, value in factors.items()}
        threat.risk_level = self.level(threat.risk_score)
        return threat

    def describe(self) -> Dict[str, Any]:
        """Model description for the report."""
        total_weight = sum(self.weights.get(name, 0.0) for name in RISK_FACTORS)
        return {
            "formula": "risk = 100 * (w_cvss*C + w_vt*V + w_freq*F + w_ids*S) / (sum of weights)",
            "factors": {
                "C": "CVSS / 10 (Vulners)",
                "V": f"(malicious + 0.5*suspicious) / {self.vt_detections_for_max:g}, max 1 (VirusTotal)",
                "F": f"related events count / {self.events_for_max:g}, max 1 (Suricata)",
                "S": "(4 - alert priority) / 3: 1 -> 1.0, 2 -> 0.67, 3 -> 0.33, no alerts -> 0 (Suricata)",
            },
            "weights": {name: round(self.weights.get(name, 0.0) / total_weight, 3) for name in RISK_FACTORS},
            "levels": {
                "critical": f">= {self.levels['critical']:g}",
                "high": f">= {self.levels['high']:g}",
                "medium": f">= {self.levels['medium']:g}",
                "low": f"< {self.levels['medium']:g}",
            },
            "levels": dict(LEVEL),
        }
