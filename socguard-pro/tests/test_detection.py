"""Tests for socguard.detection.engine — detection rules."""
import pytest
from socguard.core.schema import LogNormalizer
from socguard.detection.engine import (
    DetectionEngine, BruteForceRule, CredentialStuffingRule,
    ImpossibleTravelRule, PrivilegeEscalationRule, MalwareBehaviorRule,
    SuccessfulCompromiseRule, LogClearingRule,
)


@pytest.fixture
def auth_events():
    normalizer = LogNormalizer()
    return normalizer.parse_file("samples/auth.log")


@pytest.fixture
def malware_events():
    normalizer = LogNormalizer()
    return normalizer.parse_file("samples/app_events.json")


def test_brute_force_detection(auth_events):
    rule = BruteForceRule()
    findings = rule.analyze(auth_events)
    assert any(f.rule_id == "SGP-001" for f in findings)
    bf = [f for f in findings if f.rule_id == "SGP-001"][0]
    assert "185.220.101.45" in bf.affected_ips
    assert bf.mitre_id == "T1110"


def test_distributed_brute_force_detection(auth_events):
    rule = BruteForceRule()
    findings = rule.analyze(auth_events)
    assert any(f.rule_id == "SGP-001b" for f in findings)


def test_credential_stuffing_detection(auth_events):
    rule = CredentialStuffingRule()
    findings = rule.analyze(auth_events)
    assert any(f.rule_id == "SGP-002" for f in findings)


def test_impossible_travel_detection(auth_events):
    rule = ImpossibleTravelRule()
    findings = rule.analyze(auth_events)
    assert any(f.rule_id == "SGP-003" for f in findings)
    f = [x for x in findings if x.rule_id == "SGP-003"][0]
    assert f.mitre_id == "T1078"


def test_privilege_escalation_detection(auth_events):
    rule = PrivilegeEscalationRule()
    findings = rule.analyze(auth_events)
    assert any(f.rule_id == "SGP-004" for f in findings)
    f = [x for x in findings if x.rule_id == "SGP-004"][0]
    assert f.severity == "critical"  # sensitive commands present


def test_successful_compromise_detection(auth_events):
    rule = SuccessfulCompromiseRule()
    findings = rule.analyze(auth_events)
    assert any(f.rule_id == "SGP-006" for f in findings)
    f = findings[0]
    assert f.severity == "critical"


def test_malware_powershell_encoded_detection(malware_events):
    rule = MalwareBehaviorRule()
    findings = rule.analyze(malware_events)
    assert any(f.rule_id == "SGP-005" for f in findings)


def test_malware_temp_execution_detection(malware_events):
    rule = MalwareBehaviorRule()
    findings = rule.analyze(malware_events)
    assert any(f.rule_id == "SGP-005b" for f in findings)


def test_malware_process_chain_detection(malware_events):
    rule = MalwareBehaviorRule()
    findings = rule.analyze(malware_events)
    assert any(f.rule_id == "SGP-005c" for f in findings)


def test_log_clearing_detection(malware_events):
    rule = LogClearingRule()
    findings = rule.analyze(malware_events)
    assert any(f.rule_id == "SGP-007" for f in findings)
    assert findings[0].severity == "critical"


def test_full_detection_engine_runs_without_error(auth_events, malware_events):
    engine = DetectionEngine()
    findings1 = engine.run(auth_events)
    findings2 = engine.run(malware_events)
    assert isinstance(findings1, list)
    assert isinstance(findings2, list)
    assert len(findings1) > 0
    assert len(findings2) > 0


def test_findings_sorted_by_severity(auth_events):
    engine = DetectionEngine()
    findings = engine.run(auth_events)
    severities = [f.severity for f in findings]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    indices = [order[s] for s in severities]
    assert indices == sorted(indices)


def test_finding_to_dict_serializable(auth_events):
    engine = DetectionEngine()
    findings = engine.run(auth_events)
    for f in findings:
        d = f.to_dict()
        assert "rule_id" in d
        assert "mitre" in d
        assert "affected" in d
