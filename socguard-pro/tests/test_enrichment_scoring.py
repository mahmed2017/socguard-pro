"""Tests for socguard.enrichment, socguard.scoring, socguard.mitre, socguard.detection.response."""
import pytest
from socguard.core.schema import LogNormalizer
from socguard.detection.engine import DetectionEngine
from socguard.detection.response import ResponseEngine
from socguard.enrichment.intel import ThreatIntelEngine, detect_ioc_type
from socguard.scoring.incident import IncidentScorer
from socguard.mitre.attack import get_technique, build_mapping_table, tactic_coverage


# ---------------------------------------------------------------------------
# IOC type detection
# ---------------------------------------------------------------------------

def test_detect_ioc_type_ip():
    assert detect_ioc_type("185.220.101.45") == "ip"


def test_detect_ioc_type_domain():
    assert detect_ioc_type("malware-c2.example.net") == "domain"


def test_detect_ioc_type_hash_md5():
    assert detect_ioc_type("44d88612fea8a8f36de82e1278abb02f") == "hash"


def test_detect_ioc_type_hash_sha256():
    assert detect_ioc_type("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == "hash"


def test_detect_ioc_type_unknown():
    assert detect_ioc_type("not_an_ioc!!!") == "unknown"


# ---------------------------------------------------------------------------
# Threat intel enrichment
# ---------------------------------------------------------------------------

@pytest.fixture
def intel():
    return ThreatIntelEngine()


def test_enrich_malicious_ip(intel):
    result = intel.enrich("185.220.101.45")
    assert result["type"] == "ip"
    assert result["aggregate_score"] >= 80
    assert result["risk_level"] in ("high", "critical")
    assert result["verdict"] == "malicious"


def test_enrich_clean_ip(intel):
    result = intel.enrich("8.8.8.8")
    assert result["verdict"] == "clean"
    assert result["aggregate_score"] < 30


def test_enrich_malicious_domain(intel):
    result = intel.enrich("malware-c2.example.net")
    assert result["verdict"] == "malicious"
    assert result["aggregate_score"] >= 80


def test_enrich_malicious_hash(intel):
    result = intel.enrich("44d88612fea8a8f36de82e1278abb02f")
    assert result["verdict"] == "malicious"
    assert result["aggregate_score"] == 100


def test_enrich_unknown_ioc_type(intel):
    result = intel.enrich("###invalid###")
    assert "error" in result


def test_enrich_list(intel):
    results = intel.enrich_list(["8.8.8.8", "185.220.101.45", "# comment", ""])
    assert len(results) == 2


# ---------------------------------------------------------------------------
# Incident scoring
# ---------------------------------------------------------------------------

@pytest.fixture
def auth_findings():
    normalizer = LogNormalizer()
    events = normalizer.parse_file("samples/auth.log")
    engine = DetectionEngine()
    return engine.run(events)


def test_incident_scorer_basic(auth_findings):
    scorer = IncidentScorer()
    result = scorer.score(auth_findings)
    assert 0 <= result.score <= 100
    assert result.severity in ("Low", "Medium", "High", "Critical")
    assert result.finding_count == len(auth_findings)


def test_incident_scorer_no_findings():
    scorer = IncidentScorer()
    result = scorer.score([])
    assert result.score == 0
    assert result.severity == "Low"


def test_incident_scorer_with_iocs(auth_findings):
    scorer = IncidentScorer()
    ioc_results = [{"verdict": "malicious", "risk_level": "critical"}]
    result = scorer.score(auth_findings, ioc_results)
    assert result.factors["ioc_matches"] > 0


# ---------------------------------------------------------------------------
# MITRE mapping
# ---------------------------------------------------------------------------

def test_get_technique_known():
    t = get_technique("T1110")
    assert t["name"] == "Brute Force"
    assert "Credential Access" in t["tactic"]


def test_get_technique_unknown():
    t = get_technique("T9999")
    assert t["name"] == "Unknown Technique"


def test_build_mapping_table(auth_findings):
    table = build_mapping_table(auth_findings)
    assert len(table) > 0
    for row in table:
        assert "technique_id" in row
        assert "technique_name" in row


def test_tactic_coverage(auth_findings):
    coverage = tactic_coverage(auth_findings)
    assert isinstance(coverage, dict)
    assert sum(coverage.values()) > 0


# ---------------------------------------------------------------------------
# Response recommendation engine
# ---------------------------------------------------------------------------

def test_response_engine_generates_actions(auth_findings):
    scorer = IncidentScorer()
    incident_score = scorer.score(auth_findings)
    responder = ResponseEngine()
    actions = responder.generate(auth_findings, incident_score)
    assert len(actions) > 0
    for a in actions:
        assert a.priority in ("immediate", "high", "medium", "low")


def test_response_engine_no_findings():
    scorer = IncidentScorer()
    incident_score = scorer.score([])
    responder = ResponseEngine()
    actions = responder.generate([], incident_score)
    assert len(actions) == 1
    assert "No immediate action" in actions[0].action


def test_response_engine_block_ip_action(auth_findings):
    scorer = IncidentScorer()
    incident_score = scorer.score(auth_findings)
    responder = ResponseEngine()
    actions = responder.generate(auth_findings, incident_score)
    assert any("Block IP" in a.action for a in actions)
