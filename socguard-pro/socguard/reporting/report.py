"""
socguard/reporting/report.py
Automated SOC incident report generator.
Supports .txt, .json, and .html output formats.
"""
from __future__ import annotations
import json
import html
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Optional

from socguard.detection.engine import Finding
from socguard.detection.response import ResponseAction
from socguard.scoring.incident import IncidentScore
from socguard.mitre.attack import build_mapping_table, tactic_coverage, order_by_kill_chain


class ReportGenerator:
    """Generates SOC incident reports in txt, json, and html formats."""

    def __init__(
        self,
        findings: List[Finding],
        incident_score: IncidentScore,
        response_actions: List[ResponseAction],
        ioc_results: Optional[List[Dict[str, Any]]] = None,
        source_file: str = "unknown",
        total_events: int = 0,
    ):
        self.findings = findings
        self.incident_score = incident_score
        self.response_actions = response_actions
        self.ioc_results = ioc_results or []
        self.source_file = source_file
        self.total_events = total_events
        self.generated_at = datetime.utcnow()

    # ------------------------------------------------------------------
    # Shared data assembly
    # ------------------------------------------------------------------

    def _build_data(self) -> Dict[str, Any]:
        ordered_findings = order_by_kill_chain(self.findings)
        affected_ips = sorted({ip for f in self.findings for ip in f.affected_ips})
        affected_users = sorted({u for f in self.findings for u in f.affected_users})
        affected_hosts = sorted({h for f in self.findings for h in f.affected_hosts})

        timeline = []
        for f in ordered_findings:
            timeline.append({
                "time": f.first_seen.isoformat() if f.first_seen else "unknown",
                "title": f.title,
                "severity": f.severity,
                "mitre": f.mitre_id,
                "description": f.description,
            })
        timeline.sort(key=lambda x: x["time"])

        return {
            "report_metadata": {
                "tool": "SOCGuard Pro",
                "version": "1.0.0",
                "generated_at": self.generated_at.isoformat() + "Z",
                "source_file": self.source_file,
                "total_events_analyzed": self.total_events,
            },
            "executive_summary": self._executive_summary(),
            "incident_score": self.incident_score.to_dict(),
            "timeline": timeline,
            "affected_assets": {
                "ip_addresses": affected_ips,
                "usernames": affected_users,
                "hosts": affected_hosts,
            },
            "attack_chain": [f.to_dict() for f in ordered_findings],
            "mitre_mapping": build_mapping_table(self.findings),
            "tactic_coverage": tactic_coverage(self.findings),
            "ioc_enrichment": self.ioc_results,
            "recommended_actions": [a.to_dict() for a in self.response_actions],
        }

    def _executive_summary(self) -> str:
        if not self.findings:
            return (
                f"Analysis of {self.total_events} log events from '{self.source_file}' "
                f"found no significant security findings. Overall risk assessed as "
                f"{self.incident_score.severity} ({self.incident_score.score}/100)."
            )

        sev_counts: Dict[str, int] = {}
        for f in self.findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

        sev_str = ", ".join(f"{v} {k}" for k, v in sev_counts.items())
        top_finding = sorted(self.findings, key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(f.severity, 4))[0]

        return (
            f"Analysis of {self.total_events} log events from '{self.source_file}' identified "
            f"{len(self.findings)} security finding(s) ({sev_str}). "
            f"Overall incident severity: {self.incident_score.severity} "
            f"({self.incident_score.score}/100). "
            f"The most significant issue is '{top_finding.title}' "
            f"(MITRE {top_finding.mitre_id} - {top_finding.mitre_name}), affecting "
            f"{len(top_finding.affected_ips) + len(top_finding.affected_users)} asset(s). "
            f"{self.incident_score.summary}"
        )

    # ------------------------------------------------------------------
    # Output writers
    # ------------------------------------------------------------------

    def to_json(self, output_path: str) -> str:
        data = self._build_data()
        Path(output_path).write_text(json.dumps(data, indent=2, default=str))
        return output_path

    def to_txt(self, output_path: str) -> str:
        data = self._build_data()
        lines = []
        sep = "=" * 78

        lines.append(sep)
        lines.append("  SOCGUARD PRO — SOC INCIDENT REPORT")
        lines.append(sep)
        lines.append(f"Generated:      {data['report_metadata']['generated_at']}")
        lines.append(f"Source File:    {data['report_metadata']['source_file']}")
        lines.append(f"Events Analyzed:{data['report_metadata']['total_events_analyzed']:>6}")
        lines.append("")

        lines.append("-" * 78)
        lines.append("EXECUTIVE SUMMARY")
        lines.append("-" * 78)
        lines.append(self._wrap(data["executive_summary"]))
        lines.append("")

        lines.append("-" * 78)
        lines.append("INCIDENT SEVERITY SCORE")
        lines.append("-" * 78)
        sc = data["incident_score"]
        lines.append(f"  Score:    {sc['score']}/100")
        lines.append(f"  Severity: {sc['severity']}")
        lines.append(f"  Findings: {sc['finding_count']} total "
                      f"({sc['critical_findings']} critical, {sc['high_findings']} high)")
        lines.append("  Scoring Factors:")
        for k, v in sc["factors"].items():
            lines.append(f"    - {k.replace('_', ' ').title():<28}: {v} pts")
        lines.append("")

        lines.append("-" * 78)
        lines.append("TIMELINE")
        lines.append("-" * 78)
        if data["timeline"]:
            for evt in data["timeline"]:
                lines.append(f"  [{evt['time']}] ({evt['severity'].upper():<8}) {evt['title']}")
                lines.append(f"      MITRE {evt['mitre']}: {evt['description']}")
        else:
            lines.append("  No timeline events.")
        lines.append("")

        lines.append("-" * 78)
        lines.append("AFFECTED ASSETS")
        lines.append("-" * 78)
        aa = data["affected_assets"]
        lines.append(f"  IP Addresses : {', '.join(aa['ip_addresses']) or 'None'}")
        lines.append(f"  Usernames    : {', '.join(aa['usernames']) or 'None'}")
        lines.append(f"  Hosts        : {', '.join(aa['hosts']) or 'None'}")
        lines.append("")

        lines.append("-" * 78)
        lines.append("ATTACK CHAIN / FINDINGS")
        lines.append("-" * 78)
        if data["attack_chain"]:
            for i, f in enumerate(data["attack_chain"], 1):
                lines.append(f"\n  [{i}] {f['title']}  (Rule: {f['rule_id']}, Severity: {f['severity'].upper()})")
                lines.append(f"      Confidence : {f['confidence'] * 100:.0f}%")
                lines.append(f"      MITRE      : {f['mitre']['id']} - {f['mitre']['name']} ({f['mitre']['tactic']})")
                lines.append(f"      Description: {f['description']}")
                if f["affected"]["ips"]:
                    lines.append(f"      IPs        : {', '.join(f['affected']['ips'])}")
                if f["affected"]["users"]:
                    lines.append(f"      Users      : {', '.join(f['affected']['users'])}")
                if f["evidence"]:
                    lines.append("      Evidence:")
                    for e in f["evidence"]:
                        lines.append(f"        - {e}")
        else:
            lines.append("  No findings.")
        lines.append("")

        lines.append("-" * 78)
        lines.append("MITRE ATT&CK MAPPING")
        lines.append("-" * 78)
        if data["mitre_mapping"]:
            for m in data["mitre_mapping"]:
                lines.append(f"  {m['technique_id']:<12} {m['technique_name']:<35} {m['tactic']}")
        else:
            lines.append("  No techniques mapped.")
        lines.append("")

        lines.append("-" * 78)
        lines.append("IOC ENRICHMENT")
        lines.append("-" * 78)
        if data["ioc_enrichment"]:
            for ioc in data["ioc_enrichment"]:
                if "error" in ioc:
                    lines.append(f"  {ioc['ioc']}: ERROR - {ioc['error']}")
                    continue
                lines.append(f"  {ioc['ioc']} ({ioc['type']})")
                lines.append(f"      Score: {ioc['aggregate_score']}/100  Risk: {ioc['risk_level'].upper()}  Verdict: {ioc['verdict'].upper()}")
                for src in ioc.get("sources", []):
                    lines.append(f"      - [{src['source']}] score={src['threat_score']} verdict={src['verdict']}")
        else:
            lines.append("  No IOCs enriched.")
        lines.append("")

        lines.append("-" * 78)
        lines.append("RECOMMENDED ACTIONS")
        lines.append("-" * 78)
        if data["recommended_actions"]:
            for a in data["recommended_actions"]:
                lines.append(f"  [{a['priority'].upper():<9}] ({a['category']}) {a['action']}")
                lines.append(f"      Reason: {a['rationale']}")
        else:
            lines.append("  No actions recommended.")
        lines.append("")
        lines.append(sep)
        lines.append("END OF REPORT")
        lines.append(sep)

        content = "\n".join(lines)
        Path(output_path).write_text(content)
        return output_path

    def to_html(self, output_path: str) -> str:
        data = self._build_data()
        sev_color = {
            "critical": "#d32f2f", "high": "#f57c00",
            "medium": "#fbc02d", "low": "#388e3c",
            "Critical": "#d32f2f", "High": "#f57c00",
            "Medium": "#fbc02d", "Low": "#388e3c",
        }

        def esc(s):
            return html.escape(str(s)) if s is not None else ""

        sc = data["incident_score"]
        score_color = sev_color.get(sc["severity"], "#888")

        findings_html = ""
        for f in data["attack_chain"]:
            color = sev_color.get(f["severity"], "#888")
            evidence_html = "".join(f"<li>{esc(e)}</li>" for e in f["evidence"])
            ips = ", ".join(f["affected"]["ips"]) or "—"
            users = ", ".join(f["affected"]["users"]) or "—"
            hosts = ", ".join(f["affected"]["hosts"]) or "—"
            findings_html += f"""
            <div class="finding-card" style="border-left: 5px solid {color};">
                <div class="finding-header">
                    <span class="badge" style="background:{color}">{esc(f['severity'].upper())}</span>
                    <h3>{esc(f['title'])}</h3>
                    <span class="rule-id">{esc(f['rule_id'])}</span>
                </div>
                <p>{esc(f['description'])}</p>
                <div class="meta-grid">
                    <div><strong>MITRE ATT&amp;CK:</strong> {esc(f['mitre']['id'])} — {esc(f['mitre']['name'])} <em>({esc(f['mitre']['tactic'])})</em></div>
                    <div><strong>Confidence:</strong> {f['confidence']*100:.0f}%</div>
                    <div><strong>Affected IPs:</strong> {esc(ips)}</div>
                    <div><strong>Affected Users:</strong> {esc(users)}</div>
                    <div><strong>Affected Hosts:</strong> {esc(hosts)}</div>
                </div>
                <details>
                    <summary>Evidence</summary>
                    <ul>{evidence_html}</ul>
                </details>
            </div>"""

        timeline_html = ""
        for evt in data["timeline"]:
            color = sev_color.get(evt["severity"], "#888")
            timeline_html += f"""
            <div class="timeline-item">
                <div class="timeline-dot" style="background:{color}"></div>
                <div class="timeline-content">
                    <span class="timeline-time">{esc(evt['time'])}</span>
                    <strong>{esc(evt['title'])}</strong>
                    <span class="badge small" style="background:{color}">{esc(evt['severity'].upper())}</span>
                    <p>{esc(evt['description'])}</p>
                </div>
            </div>"""

        mitre_row_parts = []
        for m in data["mitre_mapping"]:
            mc = sev_color.get(m['severity'], "#888")
            mitre_row_parts.append(
                f"<tr><td>{esc(m['technique_id'])}</td><td>{esc(m['technique_name'])}</td>"
                f"<td>{esc(m['tactic'])}</td><td>{esc(m['related_finding'])}</td>"
                f"<td><span class='badge small' style='background:{mc}'>{esc(m['severity'].upper())}</span></td></tr>"
            )
        mitre_rows = "".join(mitre_row_parts)

        ioc_rows = ""
        for ioc in data["ioc_enrichment"]:
            if "error" in ioc:
                ioc_rows += f"<tr><td>{esc(ioc['ioc'])}</td><td colspan='4'>Error: {esc(ioc['error'])}</td></tr>"
                continue
            color = sev_color.get(ioc["risk_level"], "#888")
            sources = "<br>".join(f"{esc(s['source'])}: {s['threat_score']}/100" for s in ioc.get("sources", []))
            ioc_rows += (
                f"<tr><td>{esc(ioc['ioc'])}</td><td>{esc(ioc['type'])}</td>"
                f"<td>{ioc['aggregate_score']}/100</td>"
                f"<td><span class='badge small' style='background:{color}'>{esc(ioc['risk_level'].upper())}</span></td>"
                f"<td>{esc(ioc['verdict'].upper())}</td><td>{sources}</td></tr>"
            )

        action_rows = ""
        prio_color = {"immediate": "#d32f2f", "high": "#f57c00", "medium": "#fbc02d", "low": "#388e3c"}
        for a in data["recommended_actions"]:
            color = prio_color.get(a["priority"], "#888")
            action_rows += (
                f"<tr><td><span class='badge small' style='background:{color}'>{esc(a['priority'].upper())}</span></td>"
                f"<td>{esc(a['category'])}</td><td>{esc(a['action'])}</td>"
                f"<td>{esc(a['target'])}</td><td>{esc(a['rationale'])}</td></tr>"
            )

        aa = data["affected_assets"]

        html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SOCGuard Pro — Incident Report</title>
<style>
  :root {{
    --bg: #0d1117;
    --panel: #161b22;
    --border: #30363d;
    --text: #c9d1d9;
    --muted: #8b949e;
    --accent: #58a6ff;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    margin: 0;
    padding: 0;
    line-height: 1.6;
  }}
  .container {{ max-width: 1100px; margin: 0 auto; padding: 32px 20px 80px; }}
  header {{
    border-bottom: 2px solid var(--border);
    padding-bottom: 20px;
    margin-bottom: 28px;
  }}
  header h1 {{ margin: 0; font-size: 28px; color: #fff; }}
  header .subtitle {{ color: var(--muted); font-size: 14px; margin-top: 6px; }}
  h2 {{
    font-size: 18px;
    text-transform: uppercase;
    letter-spacing: 1px;
    color: var(--accent);
    border-bottom: 1px solid var(--border);
    padding-bottom: 8px;
    margin-top: 40px;
  }}
  .score-panel {{
    display: flex;
    align-items: center;
    gap: 28px;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 24px;
  }}
  .score-circle {{
    width: 110px; height: 110px; border-radius: 50%;
    display: flex; align-items: center; justify-content: center;
    flex-direction: column;
    font-weight: 700; font-size: 28px; color: #fff;
    border: 6px solid {score_color};
    flex-shrink: 0;
  }}
  .score-circle span {{ font-size: 12px; font-weight: 400; color: var(--muted); }}
  .factors {{ flex: 1; }}
  .factor-row {{ display: flex; justify-content: space-between; font-size: 13px; padding: 4px 0; border-bottom: 1px solid var(--border); }}
  .badge {{
    display: inline-block; padding: 3px 10px; border-radius: 4px;
    font-size: 12px; font-weight: 700; color: #fff; letter-spacing: 0.5px;
  }}
  .badge.small {{ font-size: 11px; padding: 2px 8px; }}
  .finding-card {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
    padding: 16px 20px; margin-bottom: 16px;
  }}
  .finding-header {{ display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }}
  .finding-header h3 {{ margin: 0; font-size: 16px; color: #fff; }}
  .rule-id {{ color: var(--muted); font-size: 12px; font-family: monospace; margin-left: auto; }}
  .meta-grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 6px 20px; font-size: 13px; margin: 12px 0; color: var(--muted);
  }}
  .meta-grid strong {{ color: var(--text); }}
  details {{ margin-top: 8px; font-size: 13px; }}
  details summary {{ cursor: pointer; color: var(--accent); }}
  details ul {{ margin: 8px 0 0 18px; color: var(--muted); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; background: var(--panel); border-radius: 8px; overflow: hidden; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; }}
  th {{ background: #1c2128; color: var(--muted); text-transform: uppercase; font-size: 11px; letter-spacing: 0.5px; }}
  .timeline-item {{ display: flex; gap: 16px; margin-bottom: 18px; position: relative; padding-left: 8px; }}
  .timeline-dot {{ width: 12px; height: 12px; border-radius: 50%; margin-top: 5px; flex-shrink: 0; }}
  .timeline-time {{ color: var(--muted); font-size: 12px; font-family: monospace; display: block; }}
  .asset-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 16px; }}
  .asset-box {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 16px; }}
  .asset-box h4 {{ margin: 0 0 8px; color: var(--accent); font-size: 13px; text-transform: uppercase; }}
  .exec-summary {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 18px 22px; font-size: 15px; }}
  footer {{ margin-top: 50px; text-align: center; color: var(--muted); font-size: 12px; border-top: 1px solid var(--border); padding-top: 20px; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>🛡 SOCGuard Pro — SOC Incident Report</h1>
    <div class="subtitle">
      Generated: {esc(data['report_metadata']['generated_at'])} &nbsp;|&nbsp;
      Source: {esc(data['report_metadata']['source_file'])} &nbsp;|&nbsp;
      Events analyzed: {data['report_metadata']['total_events_analyzed']}
    </div>
  </header>

  <h2>Executive Summary</h2>
  <div class="exec-summary">{esc(data['executive_summary'])}</div>

  <h2>Incident Severity Score</h2>
  <div class="score-panel">
    <div class="score-circle">
      {sc['score']}<span>/ 100</span>
    </div>
    <div class="factors">
      <div class="factor-row"><strong>Severity: {esc(sc['severity'])}</strong>
        <span>{sc['finding_count']} findings ({sc['critical_findings']} critical, {sc['high_findings']} high)</span></div>
      {"".join(f'<div class="factor-row"><span>{k.replace("_"," ").title()}</span><span>{v} pts</span></div>' for k, v in sc['factors'].items())}
    </div>
  </div>

  <h2>Timeline</h2>
  {timeline_html or "<p>No timeline events.</p>"}

  <h2>Affected Assets</h2>
  <div class="asset-grid">
    <div class="asset-box"><h4>IP Addresses</h4>{esc(', '.join(aa['ip_addresses']) or 'None')}</div>
    <div class="asset-box"><h4>Usernames</h4>{esc(', '.join(aa['usernames']) or 'None')}</div>
    <div class="asset-box"><h4>Hosts</h4>{esc(', '.join(aa['hosts']) or 'None')}</div>
  </div>

  <h2>Attack Chain / Findings</h2>
  {findings_html or "<p>No findings.</p>"}

  <h2>MITRE ATT&amp;CK Mapping</h2>
  <table>
    <tr><th>Technique ID</th><th>Technique Name</th><th>Tactic</th><th>Related Finding</th><th>Severity</th></tr>
    {mitre_rows or "<tr><td colspan='5'>No techniques mapped.</td></tr>"}
  </table>

  <h2>IOC Enrichment</h2>
  <table>
    <tr><th>IOC</th><th>Type</th><th>Score</th><th>Risk</th><th>Verdict</th><th>Sources</th></tr>
    {ioc_rows or "<tr><td colspan='6'>No IOCs enriched.</td></tr>"}
  </table>

  <h2>Recommended Actions</h2>
  <table>
    <tr><th>Priority</th><th>Category</th><th>Action</th><th>Target</th><th>Rationale</th></tr>
    {action_rows or "<tr><td colspan='5'>No actions recommended.</td></tr>"}
  </table>

  <footer>Generated by SOCGuard Pro v1.0.0 — SOC Detection, Threat Intelligence &amp; Incident Response CLI</footer>
</div>
</body>
</html>"""

        Path(output_path).write_text(html_doc)
        return output_path

    @staticmethod
    def _wrap(text: str, width: int = 76) -> str:
        import textwrap
        return "\n".join(textwrap.wrap(text, width=width))
