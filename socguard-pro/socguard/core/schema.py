"""
socguard/core/schema.py
Normalized log event schema and log normalization engine.
"""
from __future__ import annotations
import re
import csv
import json
import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, List, Dict, Any
from pathlib import Path


@dataclass
class LogEvent:
    """Normalized representation of any log event."""
    raw: str
    source_type: str          # windows_event | linux_auth | apache | nginx | json | csv
    timestamp: Optional[datetime]
    source_ip: Optional[str]
    dest_ip: Optional[str]
    username: Optional[str]
    hostname: Optional[str]
    action: Optional[str]     # login_success | login_fail | sudo | process_exec | ...
    event_id: Optional[str]   # Windows Event ID or HTTP status code
    process: Optional[str]
    command: Optional[str]
    status: Optional[str]     # success | failure
    extra: Dict[str, Any] = field(default_factory=dict)

    @property
    def event_hash(self) -> str:
        key = f"{self.timestamp}{self.source_ip}{self.username}{self.action}{self.raw[:64]}"
        return hashlib.md5(key.encode()).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hash": self.event_hash,
            "source_type": self.source_type,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "username": self.username,
            "hostname": self.hostname,
            "action": self.action,
            "event_id": self.event_id,
            "process": self.process,
            "command": self.command,
            "status": self.status,
            "extra": self.extra,
            "raw": self.raw,
        }


class LogNormalizer:
    """Multi-source log normalizer that outputs unified LogEvent objects."""

    LINUX_AUTH_PATTERNS = [
        # sshd: Failed password
        (re.compile(
            r'(?P<ts>\w{3}\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+sshd\[.*?\]:\s+'
            r'Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)',
        ), "login_fail"),
        # sshd: Accepted password
        (re.compile(
            r'(?P<ts>\w{3}\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+sshd\[.*?\]:\s+'
            r'Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+)',
        ), "login_success"),
        # sshd: Invalid user
        (re.compile(
            r'(?P<ts>\w{3}\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+sshd\[.*?\]:\s+'
            r'Invalid user (?P<user>\S+) from (?P<ip>\S+)',
        ), "login_fail"),
        # sudo usage
        (re.compile(
            r'(?P<ts>\w{3}\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+sudo\[.*?\]:\s+'
            r'(?P<user>\S+)\s+:.*COMMAND=(?P<cmd>.+)',
        ), "sudo_exec"),
        # su
        (re.compile(
            r'(?P<ts>\w{3}\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+su\[.*?\]:\s+'
            r'(?:Successful|FAILED) su for (?P<user>\S+)',
        ), "su_attempt"),
        # useradd / groupadd
        (re.compile(
            r'(?P<ts>\w{3}\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+(?P<proc>useradd|groupadd|usermod)\[.*?\]:\s+'
            r'(?P<cmd>.+)',
        ), "account_change"),
    ]

    APACHE_PATTERN = re.compile(
        r'(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) \S+" '
        r'(?P<status>\d{3}) (?P<size>\S+)'
    )

    NGINX_PATTERN = re.compile(
        r'(?P<ip>\S+) - (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) \S+" '
        r'(?P<status>\d{3}) (?P<size>\d+)'
    )

    WINDOWS_PATTERNS = [
        (re.compile(
            r'(?:Date|Time|TimeCreated).*?(?P<ts>\d{4}-\d{2}-\d{2}[\sT]\d{2}:\d{2}:\d{2})',
        ), None),
        (re.compile(r'EventID[=:\s]+(?P<eid>\d+)'), None),
        (re.compile(r'(?:Account Name|TargetUserName)[=:\s]+(?P<user>\S+)'), None),
        (re.compile(r'(?:IpAddress|Source Address)[=:\s]+(?P<ip>[\d\.]+)'), None),
        (re.compile(r'(?:Workstation|ComputerName)[=:\s]+(?P<host>\S+)'), None),
    ]

    WINDOWS_EVENT_ACTIONS = {
        "4624": "login_success",
        "4625": "login_fail",
        "4648": "login_explicit_creds",
        "4720": "account_created",
        "4728": "group_member_added",
        "4732": "group_member_added",
        "4756": "group_member_added",
        "4768": "kerberos_tgt_request",
        "4769": "kerberos_service_ticket",
        "4776": "credential_validation",
        "4798": "user_local_group_enum",
        "4799": "local_group_membership_enum",
        "7045": "service_installed",
        "1102": "audit_log_cleared",
        "4698": "scheduled_task_created",
        "4103": "powershell_pipeline",
        "4104": "powershell_script_block",
        "4688": "process_created",
    }

    def __init__(self):
        self._year = datetime.now().year

    def detect_format(self, lines: List[str]) -> str:
        sample = "\n".join(lines[:20])
        if any("EventID" in l or "TimeCreated" in l or "Account Name" in l for l in lines[:30]):
            return "windows_event"
        if any(re.search(r'sshd\[|sudo\[|su\[|useradd\[', l) for l in lines[:20]):
            return "linux_auth"
        if self.APACHE_PATTERN.match(lines[0].strip()) if lines else False:
            return "apache"
        if lines and re.match(r'\S+ - \S+ \[', lines[0].strip()):
            return "nginx"
        try:
            json.loads(lines[0].strip())
            return "json"
        except Exception:
            pass
        try:
            reader = csv.DictReader(lines[:5])
            list(reader)
            return "csv"
        except Exception:
            pass
        return "unknown"

    def parse_file(self, path: str) -> List[LogEvent]:
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Log file not found: {path}")
        with open(p, "r", errors="replace") as f:
            lines = f.readlines()
        fmt = self.detect_format([l.strip() for l in lines if l.strip()])
        return self.parse_lines(lines, fmt)

    def parse_lines(self, lines: List[str], fmt: str) -> List[LogEvent]:
        parsers = {
            "linux_auth": self._parse_linux_auth,
            "apache": self._parse_apache,
            "nginx": self._parse_nginx,
            "windows_event": self._parse_windows_event,
            "json": self._parse_json,
            "csv": self._parse_csv,
        }
        parser = parsers.get(fmt, self._parse_generic)
        events = []
        for line in lines:
            line = line.rstrip()
            if not line:
                continue
            evt = parser(line)
            if evt:
                events.append(evt)
        return events

    def _parse_ts_syslog(self, ts_str: str) -> Optional[datetime]:
        try:
            return datetime.strptime(f"{self._year} {ts_str.strip()}", "%Y %b %d %H:%M:%S")
        except Exception:
            return None

    def _parse_linux_auth(self, line: str) -> Optional[LogEvent]:
        for pattern, action in self.LINUX_AUTH_PATTERNS:
            m = pattern.search(line)
            if m:
                gd = m.groupdict()
                return LogEvent(
                    raw=line,
                    source_type="linux_auth",
                    timestamp=self._parse_ts_syslog(gd.get("ts", "")),
                    source_ip=gd.get("ip"),
                    dest_ip=None,
                    username=gd.get("user"),
                    hostname=gd.get("host"),
                    action=action,
                    event_id=None,
                    process=gd.get("proc"),
                    command=gd.get("cmd"),
                    status="failure" if "fail" in action else "success",
                )
        return None

    def _parse_apache(self, line: str) -> Optional[LogEvent]:
        m = self.APACHE_PATTERN.match(line.strip())
        if not m:
            return None
        gd = m.groupdict()
        try:
            ts = datetime.strptime(gd["ts"], "%d/%b/%Y:%H:%M:%S %z")
            ts = ts.replace(tzinfo=None)
        except Exception:
            ts = None
        status_code = gd["status"]
        action = "http_request"
        if status_code.startswith("4"):
            action = "http_client_error"
        elif status_code.startswith("5"):
            action = "http_server_error"
        return LogEvent(
            raw=line,
            source_type="apache",
            timestamp=ts,
            source_ip=gd["ip"],
            dest_ip=None,
            username=gd.get("user") if gd.get("user") != "-" else None,
            hostname=None,
            action=action,
            event_id=status_code,
            process=None,
            command=f"{gd['method']} {gd['path']}",
            status="failure" if status_code.startswith(("4", "5")) else "success",
            extra={"method": gd["method"], "path": gd["path"], "size": gd["size"]},
        )

    def _parse_nginx(self, line: str) -> Optional[LogEvent]:
        m = self.NGINX_PATTERN.match(line.strip())
        if not m:
            return None
        gd = m.groupdict()
        try:
            ts = datetime.strptime(gd["ts"], "%d/%b/%Y:%H:%M:%S %z")
            ts = ts.replace(tzinfo=None)
        except Exception:
            ts = None
        status_code = gd["status"]
        return LogEvent(
            raw=line,
            source_type="nginx",
            timestamp=ts,
            source_ip=gd["ip"],
            dest_ip=None,
            username=gd.get("user") if gd.get("user") != "-" else None,
            hostname=None,
            action="http_request",
            event_id=status_code,
            process=None,
            command=f"{gd['method']} {gd['path']}",
            status="failure" if status_code.startswith(("4", "5")) else "success",
            extra={"method": gd["method"], "path": gd["path"]},
        )

    def _parse_windows_event(self, line: str) -> Optional[LogEvent]:
        # Accumulate fields across multi-line Windows event blocks
        data: Dict[str, Any] = {}
        for pattern, _ in self.WINDOWS_PATTERNS:
            m = pattern.search(line)
            if m:
                data.update(m.groupdict())
        if not data:
            return None
        eid = data.get("eid")
        action = self.WINDOWS_EVENT_ACTIONS.get(eid, "windows_event")
        try:
            ts_str = data.get("ts", "")
            ts = datetime.fromisoformat(ts_str.replace("T", " ").split(".")[0])
        except Exception:
            ts = None
        return LogEvent(
            raw=line,
            source_type="windows_event",
            timestamp=ts,
            source_ip=data.get("ip"),
            dest_ip=None,
            username=data.get("user"),
            hostname=data.get("host"),
            action=action,
            event_id=eid,
            process=None,
            command=None,
            status="failure" if eid == "4625" else "success",
            extra=data,
        )

    def _parse_json(self, line: str) -> Optional[LogEvent]:
        try:
            obj = json.loads(line.strip())
        except Exception:
            return None
        ts = None
        for ts_key in ("timestamp", "time", "datetime", "@timestamp", "ts"):
            if ts_key in obj:
                try:
                    ts = datetime.fromisoformat(str(obj[ts_key]).replace("Z", "+00:00").split("+")[0])
                    break
                except Exception:
                    pass
        ip = obj.get("src_ip") or obj.get("source_ip") or obj.get("ip") or obj.get("clientip")
        user = obj.get("username") or obj.get("user") or obj.get("account")
        action = obj.get("action") or obj.get("event_type") or obj.get("type", "json_event")
        status = obj.get("status") or obj.get("result")
        return LogEvent(
            raw=line,
            source_type="json",
            timestamp=ts,
            source_ip=str(ip) if ip else None,
            dest_ip=obj.get("dest_ip") or obj.get("dst_ip"),
            username=user,
            hostname=obj.get("hostname") or obj.get("host"),
            action=action,
            event_id=str(obj.get("event_id", "")),
            process=obj.get("process") or obj.get("proc"),
            command=obj.get("command") or obj.get("cmd"),
            status=str(status) if status else None,
            extra=obj,
        )

    def _parse_csv(self, line: str) -> Optional[LogEvent]:
        # Single-line CSV parsing — caller typically handles headers
        try:
            reader = csv.reader([line])
            row = next(reader)
        except Exception:
            return None
        if not row:
            return None
        return LogEvent(
            raw=line,
            source_type="csv",
            timestamp=None,
            source_ip=None,
            dest_ip=None,
            username=None,
            hostname=None,
            action="csv_event",
            event_id=None,
            process=None,
            command=None,
            status=None,
            extra={"fields": row},
        )

    def _parse_generic(self, line: str) -> Optional[LogEvent]:
        ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
        ts_match = re.search(r'(\d{4}-\d{2}-\d{2}[\sT]\d{2}:\d{2}:\d{2})', line)
        ts = None
        if ts_match:
            try:
                ts = datetime.fromisoformat(ts_match.group(1).replace(" ", "T"))
            except Exception:
                pass
        return LogEvent(
            raw=line,
            source_type="unknown",
            timestamp=ts,
            source_ip=ip_match.group(1) if ip_match else None,
            dest_ip=None,
            username=None,
            hostname=None,
            action="unknown",
            event_id=None,
            process=None,
            command=None,
            status=None,
        )
