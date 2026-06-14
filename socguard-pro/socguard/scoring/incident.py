"""
socguard/scoring/incident.py
Incident severity scoring system (0-100 scale).
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import List, Dict, Any
from collections import Counter

from socguard.detection.engine import Finding


@dataclass
class IncidentScore:
    score: int                # 0-100
    severity: str             # Low / Medium / High / Critical
    factors: Dict[str, int] = field(default_factory=dict)
    summary: str = ""
    finding_count: int = 0
    critical_findings: int = 0
    high_findings: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "severity": self.severity,
            "factors": self.factors,
            "summary": self.summary,
            "finding_count": self.finding_count,
            "critical_findings": self.critical_findings,
            "high_findings": self.high_findings,
        }


class IncidentScorer:
    """
    Computes an overall incident severity score from 0-100 based on:
      - number of failed logins
      - successful compromise indicators
      - malware indicators
      - privileged account usage
      - IOC matches (enrichment results, if provided)
    """

    # Weight contribution per factor (sum capped at 100)
    WEIGHTS = {
        "failed_logins": 15,
        "successful_compromise": 30,
        "malware_indicators": 25,
        "privilege_escalation": 15,
        "ioc_matches": 15,
    }

    def score(self, findings: List[Finding], ioc_results: List[Dict[str, Any]] = None) -> IncidentScore:
        ioc_results = ioc_results or []
        factors: Dict[str, int] = {}
        severity_counts = Counter(f.severity for f in findings)

        # --- Failed logins factor ---
        brute_force_findings = [f for f in findings if f.rule_id.startswith("SGP-001")]
        total_fail_events = sum(f.event_count for f in brute_force_findings)
        factors["failed_logins"] = self._scale(total_fail_events, low=5, high=200, weight=self.WEIGHTS["failed_logins"])

        # --- Successful compromise factor ---
        compromise_findings = [f for f in findings if f.rule_id == "SGP-006"]
        if compromise_findings:
            factors["successful_compromise"] = self.WEIGHTS["successful_compromise"]
        else:
            factors["successful_compromise"] = 0

        # --- Malware indicators factor ---
        malware_findings = [f for f in findings if f.rule_id.startswith("SGP-005")]
        factors["malware_indicators"] = self._scale(
            len(malware_findings), low=1, high=3, weight=self.WEIGHTS["malware_indicators"]
        )

        # --- Privilege escalation factor ---
        privesc_findings = [f for f in findings if f.rule_id.startswith("SGP-004")]
        factors["privilege_escalation"] = self._scale(
            len(privesc_findings), low=1, high=3, weight=self.WEIGHTS["privilege_escalation"]
        )

        # --- IOC matches factor ---
        malicious_iocs = [
            r for r in ioc_results
            if r.get("verdict") == "malicious" or r.get("risk_level") in ("high", "critical")
        ]
        factors["ioc_matches"] = self._scale(
            len(malicious_iocs), low=1, high=5, weight=self.WEIGHTS["ioc_matches"]
        )

        total_score = min(100, sum(factors.values()))

        # Critical findings amplify the score
        if severity_counts.get("critical", 0) > 0:
            total_score = min(100, total_score + severity_counts["critical"] * 5)

        severity = self._severity_label(total_score)

        summary = self._build_summary(
            total_score, severity, findings, severity_counts, malicious_iocs, total_fail_events
        )

        return IncidentScore(
            score=total_score,
            severity=severity,
            factors=factors,
            summary=summary,
            finding_count=len(findings),
            critical_findings=severity_counts.get("critical", 0),
            high_findings=severity_counts.get("high", 0),
        )

    def _scale(self, value: int, low: int, high: int, weight: int) -> int:
        """Linearly scale a raw count into a 0-weight contribution."""
        if value <= 0:
            return 0
        if value >= high:
            return weight
        if value <= low:
            return int(weight * 0.3)
        ratio = (value - low) / (high - low)
        return int(weight * (0.3 + 0.7 * ratio))

    def _severity_label(self, score: int) -> str:
        if score >= 75:
            return "Critical"
        if score >= 50:
            return "High"
        if score >= 25:
            return "Medium"
        return "Low"

    def _build_summary(self, score, severity, findings, severity_counts, malicious_iocs, total_fail_events) -> str:
        parts = [f"Incident severity assessed as {severity} ({score}/100)."]
        if severity_counts.get("critical", 0):
            parts.append(f"{severity_counts['critical']} critical finding(s) detected.")
        if severity_counts.get("high", 0):
            parts.append(f"{severity_counts['high']} high-severity finding(s) detected.")
        if total_fail_events:
            parts.append(f"{total_fail_events} failed login attempts observed.")
        if malicious_iocs:
            parts.append(f"{len(malicious_iocs)} malicious IOC(s) confirmed via threat intelligence.")
        if not findings:
            parts.append("No significant threats detected in analyzed logs.")
        return " ".join(parts)
