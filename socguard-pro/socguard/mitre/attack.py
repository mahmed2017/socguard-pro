"""
socguard/mitre/attack.py
MITRE ATT&CK technique/tactic reference and mapping engine.
"""
from __future__ import annotations
from typing import Dict, Any, List, Optional


# A curated subset of MITRE ATT&CK techniques relevant to SOC detections.
ATTACK_TECHNIQUES: Dict[str, Dict[str, str]] = {
    "T1110":     {"name": "Brute Force",                              "tactic": "Credential Access"},
    "T1110.004": {"name": "Credential Stuffing",                      "tactic": "Credential Access"},
    "T1078":     {"name": "Valid Accounts",                           "tactic": "Defense Evasion, Persistence, Initial Access"},
    "T1098":     {"name": "Account Manipulation",                     "tactic": "Persistence"},
    "T1059":     {"name": "Command and Scripting Interpreter",        "tactic": "Execution"},
    "T1059.001": {"name": "PowerShell",                               "tactic": "Execution"},
    "T1055":     {"name": "Process Injection",                        "tactic": "Defense Evasion, Privilege Escalation"},
    "T1548":     {"name": "Abuse Elevation Control Mechanism",        "tactic": "Privilege Escalation, Defense Evasion"},
    "T1070.001": {"name": "Clear Windows Event Logs",                 "tactic": "Defense Evasion"},
    "T1021":     {"name": "Remote Services",                          "tactic": "Lateral Movement"},
    "T1003":     {"name": "OS Credential Dumping",                    "tactic": "Credential Access"},
    "T1486":     {"name": "Data Encrypted for Impact",                "tactic": "Impact"},
    "T1071":     {"name": "Application Layer Protocol",               "tactic": "Command and Control"},
    "T1190":     {"name": "Exploit Public-Facing Application",        "tactic": "Initial Access"},
    "T1136":     {"name": "Create Account",                           "tactic": "Persistence"},
}


def get_technique(mitre_id: str) -> Dict[str, str]:
    """Return technique info, falling back gracefully for unknown IDs."""
    return ATTACK_TECHNIQUES.get(mitre_id, {
        "name": "Unknown Technique",
        "tactic": "Unknown",
    })


def build_mapping_table(findings: List[Any]) -> List[Dict[str, Any]]:
    """Build a deduplicated MITRE mapping table from a list of Finding objects."""
    seen = set()
    table = []
    for f in findings:
        if f.mitre_id in seen:
            continue
        seen.add(f.mitre_id)
        table.append({
            "technique_id": f.mitre_id,
            "technique_name": f.mitre_name,
            "tactic": f.mitre_tactic,
            "related_finding": f.title,
            "severity": f.severity,
        })
    return table


def tactic_coverage(findings: List[Any]) -> Dict[str, int]:
    """Count findings per MITRE tactic — useful for attack-chain visualization."""
    coverage: Dict[str, int] = {}
    for f in findings:
        for tactic in f.mitre_tactic.split(","):
            tactic = tactic.strip()
            coverage[tactic] = coverage.get(tactic, 0) + 1
    return coverage


# Canonical ATT&CK kill-chain ordering for attack-chain reconstruction
TACTIC_ORDER = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]


def order_by_kill_chain(findings: List[Any]) -> List[Any]:
    """Sort findings roughly according to the MITRE ATT&CK kill chain order."""
    def sort_key(f):
        tactics = [t.strip() for t in f.mitre_tactic.split(",")]
        positions = [TACTIC_ORDER.index(t) for t in tactics if t in TACTIC_ORDER]
        return min(positions) if positions else len(TACTIC_ORDER)

    return sorted(findings, key=sort_key)
