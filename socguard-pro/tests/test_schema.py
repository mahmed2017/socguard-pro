"""Tests for socguard.core.schema — log normalization."""
import pytest
from socguard.core.schema import LogNormalizer, LogEvent


@pytest.fixture
def normalizer():
    return LogNormalizer()


def test_detect_linux_auth_format(normalizer):
    lines = [
        "Jun 14 09:15:01 web-srv-01 sshd[3001]: Failed password for root from 185.220.101.45 port 44211 ssh2"
    ]
    assert normalizer.detect_format(lines) == "linux_auth"


def test_parse_failed_ssh_login(normalizer):
    line = "Jun 14 09:15:01 web-srv-01 sshd[3001]: Failed password for root from 185.220.101.45 port 44211 ssh2"
    events = normalizer.parse_lines([line], "linux_auth")
    assert len(events) == 1
    e = events[0]
    assert e.action == "login_fail"
    assert e.username == "root"
    assert e.source_ip == "185.220.101.45"
    assert e.status == "failure"


def test_parse_accepted_ssh_login(normalizer):
    line = "Jun 14 08:01:12 web-srv-01 sshd[2231]: Accepted password for alice from 10.0.0.15 port 51223 ssh2"
    events = normalizer.parse_lines([line], "linux_auth")
    assert len(events) == 1
    assert events[0].action == "login_success"
    assert events[0].username == "alice"


def test_parse_sudo_command(normalizer):
    line = "Jun 14 09:16:01 web-srv-01 sudo[3015]: root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/cat /etc/shadow"
    events = normalizer.parse_lines([line], "linux_auth")
    assert len(events) == 1
    assert events[0].action == "sudo_exec"
    assert events[0].username == "root"
    assert "/etc/shadow" in events[0].command


def test_parse_apache_log(normalizer):
    line = '185.220.101.45 - - [14/Jun/2026:09:10:01 +0000] "GET /wp-login.php HTTP/1.1" 401 512'
    events = normalizer.parse_lines([line], "apache")
    assert len(events) == 1
    e = events[0]
    assert e.source_ip == "185.220.101.45"
    assert e.event_id == "401"
    assert e.status == "failure"


def test_parse_json_log(normalizer):
    line = '{"timestamp": "2026-06-14T13:00:00", "hostname": "WIN01", "username": "jsmith", "src_ip": "10.0.0.50", "action": "process_created", "command": "powershell.exe -enc ABC"}'
    events = normalizer.parse_lines([line], "json")
    assert len(events) == 1
    e = events[0]
    assert e.username == "jsmith"
    assert e.hostname == "WIN01"
    assert e.source_ip == "10.0.0.50"


def test_event_hash_is_deterministic(normalizer):
    line = "Jun 14 09:15:01 web-srv-01 sshd[3001]: Failed password for root from 185.220.101.45 port 44211 ssh2"
    events1 = normalizer.parse_lines([line], "linux_auth")
    events2 = normalizer.parse_lines([line], "linux_auth")
    assert events1[0].event_hash == events2[0].event_hash


def test_parse_file_full_sample(normalizer):
    events = normalizer.parse_file("samples/auth.log")
    assert len(events) > 20
    assert any(e.action == "login_fail" for e in events)
    assert any(e.action == "sudo_exec" for e in events)
