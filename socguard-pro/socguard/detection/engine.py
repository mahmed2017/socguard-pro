"""
socguard/detection/engine.py
Advanced multi-technique detection engine.
"""
from __future__ import annotations
import re
import math
from collections import defaultdict
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass, field

from socguard.core.schema import LogEvent


# ---------------------------------------------------------------------------
# Finding dataclass
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """A security finding produced by a detection rule."""
    rule_id: str
    title: str
    description: str
    severity: str          # low | medium | high | critical
    confidence: float      # 0.0–1.0
    mitre_id: str
    mitre_name: str
    mitre_tactic: str
    affected_ips: List[str] = field(default_factory=list)
    affected_users: List[str] = field(default_factory=list)
    affected_hosts: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    event_count: int = 0
    raw_events: List[LogEvent] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "confidence": round(self.confidence, 2),
            "mitre": {
                "id": self.mitre_id,
                "name": self.mitre_name,
                "tactic": self.mitre_tactic,
            },
            "affected": {
                "ips": self.affected_ips,
                "users": self.affected_users,
                "hosts": self.affected_hosts,
            },
            "evidence": self.evidence,
            "recommendations": self.recommendations,
            "timeline": {
                "first_seen": self.first_seen.isoformat() if self.first_seen else None,
                "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            },
            "event_count": self.event_count,
        }


# ---------------------------------------------------------------------------
# Base rule class
# ---------------------------------------------------------------------------

class DetectionRule:
    """Abstract base for all detection rules."""

    rule_id: str = "BASE"
    title: str = "Base Rule"
    mitre_id: str = "T0000"
    mitre_name: str = "Unknown"
    mitre_tactic: str = "Unknown"

    def analyze(self, events: List[LogEvent]) -> List[Finding]:
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Rule: Brute Force (IP + User with adaptive windowing)
# ---------------------------------------------------------------------------

class BruteForceRule(DetectionRule):
    rule_id = "SGP-001"
    title = "Brute Force Login Attack"
    mitre_id = "T1110"
    mitre_name = "Brute Force"
    mitre_tactic = "Credential Access"

    BASE_THRESHOLD = 5       # minimum fails
    WINDOW_SECONDS = 300     # 5-minute sliding window
    ADAPTIVE_FACTOR = 0.15   # percentile-based adaptive threshold

    def analyze(self, events: List[LogEvent]) -> List[Finding]:
        findings = []
        fail_events = [e for e in events if e.action in ("login_fail",) and e.source_ip]

        # IP-based aggregation
        ip_buckets: Dict[str, List[LogEvent]] = defaultdict(list)
        for e in fail_events:
            ip_buckets[e.source_ip].append(e)

        for ip, evts in ip_buckets.items():
            evts_sorted = sorted(evts, key=lambda e: e.timestamp or datetime.min)
            max_window = self._max_in_window(evts_sorted, self.WINDOW_SECONDS)
            adaptive_thresh = self._adaptive_threshold(ip_buckets)
            thresh = max(self.BASE_THRESHOLD, adaptive_thresh)

            if max_window >= thresh:
                window_evts = self._get_window_events(evts_sorted, self.WINDOW_SECONDS)
                users = list({e.username for e in window_evts if e.username})
                severity = self._severity(max_window)
                confidence = min(1.0, max_window / (thresh * 3))

                f = Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description=(
                        f"IP {ip} made {max_window} failed login attempts "
                        f"within {self.WINDOW_SECONDS}s (threshold: {thresh})"
                    ),
                    severity=severity,
                    confidence=confidence,
                    mitre_id=self.mitre_id,
                    mitre_name=self.mitre_name,
                    mitre_tactic=self.mitre_tactic,
                    affected_ips=[ip],
                    affected_users=users,
                    evidence=[
                        f"Peak: {max_window} failures in {self.WINDOW_SECONDS}s window",
                        f"Targeted users: {', '.join(users[:5]) if users else 'unknown'}",
                    ],
                    recommendations=[
                        f"Block IP {ip} at firewall/WAF",
                        "Enable account lockout policy",
                        "Review authentication logs for successful logins from this IP",
                        "Consider geo-blocking if IP is from an unexpected region",
                    ],
                    first_seen=evts_sorted[0].timestamp,
                    last_seen=evts_sorted[-1].timestamp,
                    event_count=len(window_evts),
                    raw_events=window_evts,
                )
                findings.append(f)

        # Username-based aggregation (distributed brute force)
        user_buckets: Dict[str, List[LogEvent]] = defaultdict(list)
        for e in fail_events:
            if e.username:
                user_buckets[e.username].append(e)

        for user, evts in user_buckets.items():
            unique_ips = {e.source_ip for e in evts if e.source_ip}
            if len(unique_ips) >= 3 and len(evts) >= self.BASE_THRESHOLD:
                f = Finding(
                    rule_id="SGP-001b",
                    title="Distributed Brute Force — User Targeted",
                    description=(
                        f"User '{user}' attacked from {len(unique_ips)} distinct IPs "
                        f"with {len(evts)} total failures — indicates distributed attack"
                    ),
                    severity="high",
                    confidence=min(1.0, len(unique_ips) / 10),
                    mitre_id="T1110.004",
                    mitre_name="Credential Stuffing",
                    mitre_tactic="Credential Access",
                    affected_ips=list(unique_ips)[:10],
                    affected_users=[user],
                    evidence=[
                        f"{len(unique_ips)} unique source IPs",
                        f"{len(evts)} failed attempts targeting '{user}'",
                    ],
                    recommendations=[
                        f"Lock account '{user}' immediately",
                        "Enforce MFA on targeted account",
                        "Block all attacking IPs at perimeter",
                    ],
                    first_seen=min((e.timestamp for e in evts if e.timestamp), default=None),
                    last_seen=max((e.timestamp for e in evts if e.timestamp), default=None),
                    event_count=len(evts),
                    raw_events=evts,
                )
                findings.append(f)

        return findings

    def _max_in_window(self, evts: List[LogEvent], window_secs: int) -> int:
        if not evts:
            return 0
        max_count = 1
        for i, start in enumerate(evts):
            if start.timestamp is None:
                continue
            count = sum(
                1 for e in evts[i:]
                if e.timestamp and (e.timestamp - start.timestamp).total_seconds() <= window_secs
            )
            max_count = max(max_count, count)
        return max_count

    def _get_window_events(self, evts: List[LogEvent], window_secs: int) -> List[LogEvent]:
        best_start, best_count, best_evts = 0, 0, evts
        for i, start in enumerate(evts):
            if start.timestamp is None:
                continue
            window = [
                e for e in evts[i:]
                if e.timestamp and (e.timestamp - start.timestamp).total_seconds() <= window_secs
            ]
            if len(window) > best_count:
                best_count = len(window)
                best_evts = window
        return best_evts

    def _adaptive_threshold(self, ip_buckets: Dict[str, List]) -> int:
        if not ip_buckets:
            return self.BASE_THRESHOLD
        counts = sorted(len(v) for v in ip_buckets.values())
        idx = int(len(counts) * (1 - self.ADAPTIVE_FACTOR))
        return max(self.BASE_THRESHOLD, counts[min(idx, len(counts) - 1)])

    def _severity(self, count: int) -> str:
        if count >= 100:
            return "critical"
        if count >= 30:
            return "high"
        if count >= 10:
            return "medium"
        return "low"


# ---------------------------------------------------------------------------
# Rule: Credential Stuffing
# ---------------------------------------------------------------------------

class CredentialStuffingRule(DetectionRule):
    rule_id = "SGP-002"
    title = "Credential Stuffing Attack"
    mitre_id = "T1110.004"
    mitre_name = "Credential Stuffing"
    mitre_tactic = "Credential Access"

    def analyze(self, events: List[LogEvent]) -> List[Finding]:
        findings = []
        fail_events = [e for e in events if e.action == "login_fail" and e.source_ip]

        # Detect: single IP → many distinct usernames
        ip_users: Dict[str, set] = defaultdict(set)
        ip_evts: Dict[str, List[LogEvent]] = defaultdict(list)
        for e in fail_events:
            if e.username:
                ip_users[e.source_ip].add(e.username)
                ip_evts[e.source_ip].append(e)

        for ip, users in ip_users.items():
            if len(users) >= 5:
                evts = ip_evts[ip]
                f = Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description=(
                        f"IP {ip} attempted logins against {len(users)} different accounts — "
                        "indicative of credential stuffing with a credential list"
                    ),
                    severity="high" if len(users) >= 20 else "medium",
                    confidence=min(1.0, len(users) / 20),
                    mitre_id=self.mitre_id,
                    mitre_name=self.mitre_name,
                    mitre_tactic=self.mitre_tactic,
                    affected_ips=[ip],
                    affected_users=list(users)[:20],
                    evidence=[
                        f"{len(users)} unique accounts targeted from single IP {ip}",
                        f"Total attempts: {len(evts)}",
                    ],
                    recommendations=[
                        f"Block IP {ip} at all entry points",
                        "Implement CAPTCHA on login forms",
                        "Enable breach password detection",
                        "Force password resets for targeted accounts",
                    ],
                    first_seen=min((e.timestamp for e in evts if e.timestamp), default=None),
                    last_seen=max((e.timestamp for e in evts if e.timestamp), default=None),
                    event_count=len(evts),
                    raw_events=evts,
                )
                findings.append(f)

        return findings


# ---------------------------------------------------------------------------
# Rule: Impossible Travel
# ---------------------------------------------------------------------------

# Mock geo database (real implementation uses MaxMind GeoIP2)
_MOCK_GEO: Dict[str, Tuple[float, float, str]] = {
    "1.": (35.6762, 139.6503, "Tokyo, Japan"),
    "2.": (51.5074, -0.1278, "London, UK"),
    "3.": (40.7128, -74.0060, "New York, US"),
    "4.": (48.8566, 2.3522, "Paris, France"),
    "5.": (55.7558, 37.6176, "Moscow, Russia"),
    "6.": (-23.5505, -46.6333, "Sao Paulo, Brazil"),
    "7.": (28.6139, 77.2090, "New Delhi, India"),
    "8.": (39.9042, 116.4074, "Beijing, China"),
    "9.": (37.7749, -122.4194, "San Francisco, US"),
    "10.": (-33.8688, 151.2093, "Sydney, Australia"),
}


def _mock_geoip(ip: str) -> Optional[Tuple[float, float, str]]:
    for prefix, geo in _MOCK_GEO.items():
        if ip.startswith(prefix):
            return geo
    # Generate deterministic coords from IP octets
    try:
        parts = [int(x) for x in ip.split(".")]
        lat = (parts[0] - 128) * 1.4
        lon = (parts[1] - 128) * 2.8
        return (round(lat, 2), round(lon, 2), f"Unknown Region ({ip[:8]}...)")
    except Exception:
        return None


def _haversine(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    R = 6371.0
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)
    a = math.sin(dlat / 2) ** 2 + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon / 2) ** 2
    return R * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))


class ImpossibleTravelRule(DetectionRule):
    rule_id = "SGP-003"
    title = "Impossible Travel Detected"
    mitre_id = "T1078"
    mitre_name = "Valid Accounts"
    mitre_tactic = "Defense Evasion / Persistence"

    MAX_SPEED_KMH = 900  # max plausible travel (commercial aircraft)

    def analyze(self, events: List[LogEvent]) -> List[Finding]:
        findings = []
        success_events = [
            e for e in events
            if e.action in ("login_success", "login_explicit_creds") and e.username and e.source_ip
        ]
        user_logins: Dict[str, List[LogEvent]] = defaultdict(list)
        for e in success_events:
            user_logins[e.username].append(e)

        for user, evts in user_logins.items():
            evts_sorted = sorted(evts, key=lambda e: e.timestamp or datetime.min)
            for i in range(len(evts_sorted) - 1):
                e1, e2 = evts_sorted[i], evts_sorted[i + 1]
                if not e1.timestamp or not e2.timestamp:
                    continue
                geo1 = _mock_geoip(e1.source_ip)
                geo2 = _mock_geoip(e2.source_ip)
                if not geo1 or not geo2:
                    continue
                dist_km = _haversine(geo1[0], geo1[1], geo2[0], geo2[1])
                delta_h = (e2.timestamp - e1.timestamp).total_seconds() / 3600
                if delta_h <= 0 or dist_km < 500:
                    continue
                req_speed = dist_km / delta_h
                if req_speed > self.MAX_SPEED_KMH:
                    f = Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=(
                            f"User '{user}' logged in from {geo1[2]} then {geo2[2]} "
                            f"({dist_km:.0f} km) in {delta_h:.1f}h — "
                            f"requires {req_speed:.0f} km/h (max feasible: {self.MAX_SPEED_KMH})"
                        ),
                        severity="high",
                        confidence=min(1.0, req_speed / 5000),
                        mitre_id=self.mitre_id,
                        mitre_name=self.mitre_name,
                        mitre_tactic=self.mitre_tactic,
                        affected_ips=[e1.source_ip, e2.source_ip],
                        affected_users=[user],
                        evidence=[
                            f"Login 1: {e1.source_ip} from {geo1[2]} at {e1.timestamp}",
                            f"Login 2: {e2.source_ip} from {geo2[2]} at {e2.timestamp}",
                            f"Distance: {dist_km:.0f} km in {delta_h:.1f}h",
                            f"Required speed: {req_speed:.0f} km/h",
                        ],
                        recommendations=[
                            f"Suspend user account '{user}' pending investigation",
                            "Verify user identity via out-of-band channel",
                            "Review all actions taken during both sessions",
                            "Check for VPN/proxy usage by the user",
                        ],
                        first_seen=e1.timestamp,
                        last_seen=e2.timestamp,
                        event_count=2,
                        raw_events=[e1, e2],
                    )
                    findings.append(f)

        return findings


# ---------------------------------------------------------------------------
# Rule: Privilege Escalation
# ---------------------------------------------------------------------------

class PrivilegeEscalationRule(DetectionRule):
    rule_id = "SGP-004"
    title = "Privilege Escalation Activity"
    mitre_id = "T1548"
    mitre_name = "Abuse Elevation Control Mechanism"
    mitre_tactic = "Privilege Escalation"

    SUDO_SPIKE_THRESHOLD = 10
    SENSITIVE_COMMANDS = [
        "chmod 777", "chmod +s", "chown root", "/etc/passwd", "/etc/shadow",
        "visudo", "usermod -aG sudo", "usermod -aG wheel", "passwd root",
        "su -", "sudo su", "pkexec", "setuid", "setgid",
    ]

    def analyze(self, events: List[LogEvent]) -> List[Finding]:
        findings = []
        sudo_events = [e for e in events if e.action == "sudo_exec"]
        account_events = [e for e in events if e.action == "account_change"]
        group_events = [e for e in events if e.action in ("group_member_added", "account_created")]
        win_events = [e for e in events if e.event_id in ("4728", "4732", "4756")]

        # Sudo spike detection
        user_sudo: Dict[str, List[LogEvent]] = defaultdict(list)
        for e in sudo_events:
            if e.username:
                user_sudo[e.username].append(e)

        for user, evts in user_sudo.items():
            if len(evts) >= self.SUDO_SPIKE_THRESHOLD:
                sensitive = [
                    e for e in evts
                    if e.command and any(s in e.command for s in self.SENSITIVE_COMMANDS)
                ]
                severity = "critical" if sensitive else "medium"
                f = Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description=f"User '{user}' executed {len(evts)} sudo commands (spike detected)",
                    severity=severity,
                    confidence=min(1.0, len(evts) / (self.SUDO_SPIKE_THRESHOLD * 2)),
                    mitre_id=self.mitre_id,
                    mitre_name=self.mitre_name,
                    mitre_tactic=self.mitre_tactic,
                    affected_users=[user],
                    evidence=[
                        f"{len(evts)} sudo executions by '{user}'",
                        f"Sensitive commands detected: {len(sensitive)}",
                    ] + ([f"CMD: {e.command}" for e in sensitive[:3]]),
                    recommendations=[
                        f"Review sudo activity for user '{user}'",
                        "Audit /var/log/auth.log and /var/log/secure",
                        "Verify user needs elevated privileges",
                        "Enable sudo alerting via auditd",
                    ],
                    first_seen=min((e.timestamp for e in evts if e.timestamp), default=None),
                    last_seen=max((e.timestamp for e in evts if e.timestamp), default=None),
                    event_count=len(evts),
                    raw_events=evts,
                )
                findings.append(f)

        # Admin group modification (Linux)
        for e in account_events:
            if e.command and any(s in e.command for s in ("sudo", "wheel", "admin", "root")):
                f = Finding(
                    rule_id="SGP-004b",
                    title="Privilege Group Modification",
                    description=f"Account modification adding user to privileged group: {e.command}",
                    severity="high",
                    confidence=0.9,
                    mitre_id="T1098",
                    mitre_name="Account Manipulation",
                    mitre_tactic="Persistence",
                    affected_users=[e.username] if e.username else [],
                    affected_hosts=[e.hostname] if e.hostname else [],
                    evidence=[f"Command: {e.command}", f"By user: {e.username}"],
                    recommendations=[
                        "Verify if this change was authorized",
                        "Check PAM configuration for unauthorized modifications",
                        "Audit /etc/group and /etc/sudoers",
                    ],
                    first_seen=e.timestamp,
                    last_seen=e.timestamp,
                    event_count=1,
                    raw_events=[e],
                )
                findings.append(f)

        # Windows: group membership changes (EID 4728, 4732, 4756)
        for e in win_events:
            f = Finding(
                rule_id="SGP-004c",
                title="Windows Privileged Group Membership Change",
                description=f"EventID {e.event_id}: Security group membership changed",
                severity="high",
                confidence=0.85,
                mitre_id="T1098",
                mitre_name="Account Manipulation",
                mitre_tactic="Persistence",
                affected_users=[e.username] if e.username else [],
                affected_hosts=[e.hostname] if e.hostname else [],
                affected_ips=[e.source_ip] if e.source_ip else [],
                evidence=[f"EventID {e.event_id}", f"Account: {e.username}"],
                recommendations=[
                    "Audit Active Directory group changes",
                    "Verify change was ticket-based and authorized",
                    "Review user's recent activity",
                ],
                first_seen=e.timestamp,
                last_seen=e.timestamp,
                event_count=1,
                raw_events=[e],
            )
            findings.append(f)

        return findings


# ---------------------------------------------------------------------------
# Rule: Malware Behavior
# ---------------------------------------------------------------------------

class MalwareBehaviorRule(DetectionRule):
    rule_id = "SGP-005"
    title = "Malware Behavioral Indicators"
    mitre_id = "T1059"
    mitre_name = "Command and Scripting Interpreter"
    mitre_tactic = "Execution"

    ENCODED_PS_RE = re.compile(
        r'(?i)(?:powershell|pwsh).*?(?:-enc(?:odedcommand)?)\s+[A-Za-z0-9+/=]{20,}',
        re.IGNORECASE,
    )
    TEMP_EXEC_RE = re.compile(
        r'(?i)(?:cmd|powershell|wscript|cscript|mshta|rundll32|regsvr32).*?'
        r'(?:%temp%|\\temp\\|\\appdata\\|\\programdata\\)',
        re.IGNORECASE,
    )
    SUSPICIOUS_CHAINS = [
        ("cmd.exe", "powershell"),
        ("winword.exe", "powershell"),
        ("excel.exe", "cmd"),
        ("outlook.exe", "wscript"),
        ("mshta.exe", "powershell"),
        ("regsvr32.exe", "scrobj"),
    ]

    def analyze(self, events: List[LogEvent]) -> List[Finding]:
        findings = []
        cmd_events = [
            e for e in events
            if e.command or (e.action in ("process_created", "powershell_script_block", "powershell_pipeline"))
        ]

        # PowerShell encoded command detection
        ps_encoded = [
            e for e in cmd_events
            if e.command and self.ENCODED_PS_RE.search(e.command)
        ]
        if ps_encoded:
            f = Finding(
                rule_id=self.rule_id,
                title="PowerShell Encoded Command Execution",
                description=f"Detected {len(ps_encoded)} PowerShell invocations with Base64-encoded payloads",
                severity="high",
                confidence=0.9,
                mitre_id="T1059.001",
                mitre_name="PowerShell",
                mitre_tactic="Execution",
                affected_users=list({e.username for e in ps_encoded if e.username}),
                affected_hosts=list({e.hostname for e in ps_encoded if e.hostname}),
                evidence=[
                    f"Encoded PS command detected: {e.command[:120]}..." for e in ps_encoded[:3]
                ],
                recommendations=[
                    "Decode and analyze Base64 payload immediately",
                    "Enable PowerShell Script Block Logging (EID 4104)",
                    "Consider PowerShell Constrained Language Mode",
                    "Check for persistence mechanisms (scheduled tasks, registry run keys)",
                ],
                first_seen=min((e.timestamp for e in ps_encoded if e.timestamp), default=None),
                last_seen=max((e.timestamp for e in ps_encoded if e.timestamp), default=None),
                event_count=len(ps_encoded),
                raw_events=ps_encoded,
            )
            findings.append(f)

        # Execution from temp/appdata
        temp_execs = [
            e for e in cmd_events
            if e.command and self.TEMP_EXEC_RE.search(e.command)
        ]
        if temp_execs:
            f = Finding(
                rule_id="SGP-005b",
                title="Suspicious Execution from Temp/AppData",
                description=f"{len(temp_execs)} processes executed from temporary/user-writable directories",
                severity="high",
                confidence=0.8,
                mitre_id="T1059",
                mitre_name="Command and Scripting Interpreter",
                mitre_tactic="Execution",
                affected_users=list({e.username for e in temp_execs if e.username}),
                affected_hosts=list({e.hostname for e in temp_execs if e.hostname}),
                evidence=[f"Exec: {e.command[:100]}" for e in temp_execs[:5]],
                recommendations=[
                    "Quarantine affected endpoint immediately",
                    "Run full AV/EDR scan",
                    "Check autoruns and scheduled tasks",
                    "Collect memory image for forensics",
                ],
                first_seen=min((e.timestamp for e in temp_execs if e.timestamp), default=None),
                last_seen=max((e.timestamp for e in temp_execs if e.timestamp), default=None),
                event_count=len(temp_execs),
                raw_events=temp_execs,
            )
            findings.append(f)

        # Suspicious parent-child process chains
        for parent_proc, child_proc in self.SUSPICIOUS_CHAINS:
            chain_evts = [
                e for e in cmd_events
                if e.command and parent_proc.lower() in e.command.lower() and child_proc.lower() in e.command.lower()
            ]
            if chain_evts:
                f = Finding(
                    rule_id="SGP-005c",
                    title=f"Suspicious Process Chain: {parent_proc} → {child_proc}",
                    description=f"Anomalous parent-child process relationship detected ({parent_proc} spawning {child_proc})",
                    severity="critical",
                    confidence=0.85,
                    mitre_id="T1055",
                    mitre_name="Process Injection",
                    mitre_tactic="Defense Evasion",
                    affected_hosts=list({e.hostname for e in chain_evts if e.hostname}),
                    evidence=[f"Process chain: {e.command[:100]}" for e in chain_evts[:3]],
                    recommendations=[
                        "Isolate affected endpoint from network",
                        "Collect forensic image",
                        "Analyze parent process for initial compromise vector",
                        "Check for lateral movement from compromised host",
                    ],
                    first_seen=min((e.timestamp for e in chain_evts if e.timestamp), default=None),
                    last_seen=max((e.timestamp for e in chain_evts if e.timestamp), default=None),
                    event_count=len(chain_evts),
                    raw_events=chain_evts,
                )
                findings.append(f)

        return findings


# ---------------------------------------------------------------------------
# Rule: Successful Compromise (post-auth anomaly)
# ---------------------------------------------------------------------------

class SuccessfulCompromiseRule(DetectionRule):
    rule_id = "SGP-006"
    title = "Successful Login After Repeated Failures"
    mitre_id = "T1078"
    mitre_name = "Valid Accounts"
    mitre_tactic = "Defense Evasion / Initial Access"

    def analyze(self, events: List[LogEvent]) -> List[Finding]:
        findings = []
        fail_evts = [e for e in events if e.action == "login_fail" and e.source_ip]
        success_evts = [e for e in events if e.action == "login_success" and e.source_ip]

        # IP: many failures then success
        ip_fails: Dict[str, List[LogEvent]] = defaultdict(list)
        ip_successes: Dict[str, List[LogEvent]] = defaultdict(list)
        for e in fail_evts:
            ip_fails[e.source_ip].append(e)
        for e in success_evts:
            ip_successes[e.source_ip].append(e)

        for ip, succ_evts in ip_successes.items():
            fails = ip_fails.get(ip, [])
            if len(fails) >= 3:
                f = Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description=(
                        f"IP {ip} had {len(fails)} failed logins followed by successful authentication — "
                        "possible successful brute force compromise"
                    ),
                    severity="critical",
                    confidence=min(1.0, len(fails) / 10),
                    mitre_id=self.mitre_id,
                    mitre_name=self.mitre_name,
                    mitre_tactic=self.mitre_tactic,
                    affected_ips=[ip],
                    affected_users=list({e.username for e in succ_evts if e.username}),
                    evidence=[
                        f"{len(fails)} failures followed by {len(succ_evts)} successful login(s)",
                        f"Successful user(s): {[e.username for e in succ_evts[:3]]}",
                    ],
                    recommendations=[
                        "IMMEDIATE: Lock all accounts accessed from this IP",
                        "Terminate active sessions from this IP",
                        f"Block IP {ip} at perimeter",
                        "Check for lateral movement and data exfiltration",
                        "Reset compromised account credentials",
                    ],
                    first_seen=min(
                        (e.timestamp for e in fails + succ_evts if e.timestamp), default=None
                    ),
                    last_seen=max(
                        (e.timestamp for e in succ_evts if e.timestamp), default=None
                    ),
                    event_count=len(fails) + len(succ_evts),
                    raw_events=fails[:5] + succ_evts[:5],
                )
                findings.append(f)

        return findings


# ---------------------------------------------------------------------------
# Rule: Log Clearing (anti-forensics)
# ---------------------------------------------------------------------------

class LogClearingRule(DetectionRule):
    rule_id = "SGP-007"
    title = "Audit Log Clearing Detected"
    mitre_id = "T1070.001"
    mitre_name = "Clear Windows Event Logs"
    mitre_tactic = "Defense Evasion"

    def analyze(self, events: List[LogEvent]) -> List[Finding]:
        findings = []
        clear_evts = [e for e in events if e.event_id == "1102" or e.action == "log_cleared"]
        if clear_evts:
            f = Finding(
                rule_id=self.rule_id,
                title=self.title,
                description=f"Audit log clearing detected ({len(clear_evts)} occurrences) — potential evidence destruction",
                severity="critical",
                confidence=1.0,
                mitre_id=self.mitre_id,
                mitre_name=self.mitre_name,
                mitre_tactic=self.mitre_tactic,
                affected_users=list({e.username for e in clear_evts if e.username}),
                affected_hosts=list({e.hostname for e in clear_evts if e.hostname}),
                evidence=[f"EventID 1102 at {e.timestamp}" for e in clear_evts[:5]],
                recommendations=[
                    "CRITICAL: Assume active attacker — initiate IR process",
                    "Forward logs to SIEM before any additional clearing",
                    "Check for other persistence mechanisms",
                    "Correlate with events just before clearing occurred",
                ],
                first_seen=min((e.timestamp for e in clear_evts if e.timestamp), default=None),
                last_seen=max((e.timestamp for e in clear_evts if e.timestamp), default=None),
                event_count=len(clear_evts),
                raw_events=clear_evts,
            )
            findings.append(f)
        return findings


# ---------------------------------------------------------------------------
# Detection Engine
# ---------------------------------------------------------------------------

class DetectionEngine:
    """Orchestrates all detection rules against a set of log events."""

    def __init__(self):
        self.rules: List[DetectionRule] = [
            BruteForceRule(),
            CredentialStuffingRule(),
            ImpossibleTravelRule(),
            PrivilegeEscalationRule(),
            MalwareBehaviorRule(),
            SuccessfulCompromiseRule(),
            LogClearingRule(),
        ]

    def run(self, events: List[LogEvent]) -> List[Finding]:
        all_findings: List[Finding] = []
        for rule in self.rules:
            try:
                rule_findings = rule.analyze(events)
                all_findings.extend(rule_findings)
            except Exception as exc:
                # Don't crash entire scan if one rule fails
                pass
        # Deduplicate by title+ips+users key
        seen = set()
        deduped = []
        for f in all_findings:
            key = (f.rule_id, tuple(sorted(f.affected_ips)), tuple(sorted(f.affected_users)))
            if key not in seen:
                seen.add(key)
                deduped.append(f)
        return sorted(deduped, key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x.severity, 4))
