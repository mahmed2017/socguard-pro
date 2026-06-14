"""
socguard/detection/response.py
Rule-based response recommendation engine.
Generates SOC-realistic remediation/response actions per finding & incident.
"""
from __future__ import annotations
from typing import List, Dict, Any
from dataclasses import dataclass, field

from socguard.detection.engine import Finding
from socguard.scoring.incident import IncidentScore


@dataclass
class ResponseAction:
    action: str
    priority: str          # immediate | high | medium | low
    category: str          # containment | eradication | recovery | investigation
    target: str             # ip / user / host / general
    rationale: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action,
            "priority": self.priority,
            "category": self.category,
            "target": self.target,
            "rationale": self.rationale,
        }


class ResponseEngine:
    """
    Rule-based engine that maps findings + incident score to
    concrete, prioritized response actions.
    """

    def generate(self, findings: List[Finding], incident_score: IncidentScore) -> List[ResponseAction]:
        actions: List[ResponseAction] = []

        for f in findings:
            priority = self._priority_for_severity(f.severity)

            # Block IP
            for ip in f.affected_ips:
                actions.append(ResponseAction(
                    action=f"Block IP address {ip} at firewall/WAF/IPS",
                    priority=priority,
                    category="containment",
                    target=ip,
                    rationale=f"Associated with: {f.title} ({f.rule_id})",
                ))

            # Disable user account — for credential compromise / privilege escalation
            if f.rule_id in ("SGP-001b", "SGP-002", "SGP-006") or f.rule_id.startswith("SGP-004"):
                for user in f.affected_users:
                    actions.append(ResponseAction(
                        action=f"Disable user account '{user}' pending investigation",
                        priority="immediate" if f.severity == "critical" else priority,
                        category="containment",
                        target=user,
                        rationale=f"Account implicated in: {f.title}",
                    ))

            # Reset password — for brute force / stuffing / compromise
            if f.rule_id in ("SGP-001", "SGP-001b", "SGP-002", "SGP-006", "SGP-003"):
                for user in f.affected_users:
                    actions.append(ResponseAction(
                        action=f"Force password reset for user '{user}'",
                        priority=priority,
                        category="eradication",
                        target=user,
                        rationale=f"Credentials potentially compromised via: {f.title}",
                    ))

            # Isolate endpoint — for malware behavior
            if f.rule_id.startswith("SGP-005"):
                for host in (f.affected_hosts or ["affected-endpoint"]):
                    actions.append(ResponseAction(
                        action=f"Isolate endpoint '{host}' from network immediately",
                        priority="immediate",
                        category="containment",
                        target=host,
                        rationale=f"Malware behavioral indicator: {f.title}",
                    ))
                actions.append(ResponseAction(
                    action="Trigger EDR full-scan and memory capture on affected host(s)",
                    priority="immediate",
                    category="investigation",
                    target=", ".join(f.affected_hosts) or "affected-endpoint",
                    rationale=f"Required for forensic analysis of: {f.title}",
                ))

            # Escalate severity — for critical findings
            if f.severity == "critical":
                actions.append(ResponseAction(
                    action=f"Escalate incident to Tier 2/3 SOC and IR team (rule {f.rule_id})",
                    priority="immediate",
                    category="investigation",
                    target="SOC Team",
                    rationale=f"Critical severity finding: {f.title}",
                ))

            # Log clearing -> activate IR plan
            if f.rule_id == "SGP-007":
                actions.append(ResponseAction(
                    action="Activate full Incident Response plan — assume active intrusion",
                    priority="immediate",
                    category="investigation",
                    target="general",
                    rationale="Audit log clearing indicates active anti-forensic activity",
                ))

        # Incident-level overall actions
        if incident_score.severity in ("Critical", "High"):
            actions.append(ResponseAction(
                action="Notify incident commander and initiate IR runbook",
                priority="immediate",
                category="investigation",
                target="SOC Team",
                rationale=f"Overall incident severity: {incident_score.severity} ({incident_score.score}/100)",
            ))
            actions.append(ResponseAction(
                action="Preserve forensic evidence — snapshot logs, memory, and disk where applicable",
                priority="immediate",
                category="investigation",
                target="general",
                rationale="Required for root-cause analysis and potential legal/compliance needs",
            ))

        if incident_score.severity == "Low" and not findings:
            actions.append(ResponseAction(
                action="No immediate action required — continue routine monitoring",
                priority="low",
                category="recovery",
                target="general",
                rationale="No significant threats detected in this scan",
            ))

        return self._dedupe(actions)

    def _priority_for_severity(self, severity: str) -> str:
        return {
            "critical": "immediate",
            "high": "high",
            "medium": "medium",
            "low": "low",
        }.get(severity, "medium")

    def _dedupe(self, actions: List[ResponseAction]) -> List[ResponseAction]:
        seen = set()
        result = []
        priority_order = {"immediate": 0, "high": 1, "medium": 2, "low": 3}
        for a in sorted(actions, key=lambda x: priority_order.get(x.priority, 4)):
            key = (a.action, a.target)
            if key not in seen:
                seen.add(key)
                result.append(a)
        return result
