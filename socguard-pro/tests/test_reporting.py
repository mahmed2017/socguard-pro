"""Tests for socguard.reporting.report — report generation."""
import os
import json
import pytest
from socguard.core.schema import LogNormalizer
from socguard.detection.engine import DetectionEngine
from socguard.detection.response import ResponseEngine
from socguard.scoring.incident import IncidentScorer
from socguard.reporting.report import ReportGenerator


@pytest.fixture
def pipeline_result():
    normalizer = LogNormalizer()
    events = normalizer.parse_file("samples/auth.log")
    engine = DetectionEngine()
    findings = engine.run(events)
    scorer = IncidentScorer()
    incident_score = scorer.score(findings)
    responder = ResponseEngine()
    actions = responder.generate(findings, incident_score)
    return events, findings, incident_score, actions


@pytest.fixture
def report_gen(pipeline_result):
    events, findings, incident_score, actions = pipeline_result
    return ReportGenerator(
        findings=findings,
        incident_score=incident_score,
        response_actions=actions,
        ioc_results=[],
        source_file="samples/auth.log",
        total_events=len(events),
    )


def test_to_json(report_gen, tmp_path):
    out = tmp_path / "report.json"
    report_gen.to_json(str(out))
    assert out.exists()
    data = json.loads(out.read_text())
    assert "executive_summary" in data
    assert "incident_score" in data
    assert "attack_chain" in data
    assert "mitre_mapping" in data
    assert "recommended_actions" in data


def test_to_txt(report_gen, tmp_path):
    out = tmp_path / "report.txt"
    report_gen.to_txt(str(out))
    assert out.exists()
    content = out.read_text()
    assert "SOCGUARD PRO" in content
    assert "EXECUTIVE SUMMARY" in content
    assert "INCIDENT SEVERITY SCORE" in content
    assert "MITRE ATT&CK MAPPING" in content


def test_to_html(report_gen, tmp_path):
    out = tmp_path / "report.html"
    report_gen.to_html(str(out))
    assert out.exists()
    content = out.read_text()
    assert content.startswith("<!DOCTYPE html>")
    assert "SOCGuard Pro" in content
    assert "score-circle" in content


def test_executive_summary_no_findings():
    scorer = IncidentScorer()
    incident_score = scorer.score([])
    gen = ReportGenerator(
        findings=[], incident_score=incident_score, response_actions=[],
        ioc_results=[], source_file="empty.log", total_events=0,
    )
    summary = gen._executive_summary()
    assert "no significant security findings" in summary
