"""
socguard/cli.py
SOCGuard Pro — Professional CLI entry point.
"""
from __future__ import annotations
import os
import sys
import json
import time
from pathlib import Path
from datetime import datetime

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich import box

from socguard.core.schema import LogNormalizer
from socguard.detection.engine import DetectionEngine, Finding
from socguard.detection.response import ResponseEngine
from socguard.enrichment.intel import ThreatIntelEngine, detect_ioc_type
from socguard.scoring.incident import IncidentScorer
from socguard.reporting.report import ReportGenerator
from socguard.mitre.attack import get_technique

console = Console()

SEVERITY_COLORS = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "bold yellow",
    "low": "green",
}

RISK_COLORS = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "bold yellow",
    "low": "green",
}


def _banner():
    console.print(Panel.fit(
        "[bold cyan]SOCGuard Pro[/bold cyan] v1.0.0\n"
        "[dim]SOC Detection, Threat Intelligence & Incident Response CLI[/dim]",
        border_style="cyan",
    ))


def _print_findings_table(findings):
    if not findings:
        console.print("[green]✓ No security findings detected.[/green]")
        return

    table = Table(title="Detection Findings", box=box.ROUNDED, show_lines=True)
    table.add_column("Severity", justify="center")
    table.add_column("Rule")
    table.add_column("Title")
    table.add_column("MITRE")
    table.add_column("Affected", overflow="fold")
    table.add_column("Confidence", justify="right")

    for f in findings:
        style = SEVERITY_COLORS.get(f.severity, "white")
        affected = []
        if f.affected_ips:
            affected.append(f"IP: {', '.join(f.affected_ips[:3])}")
        if f.affected_users:
            affected.append(f"User: {', '.join(f.affected_users[:3])}")
        if f.affected_hosts:
            affected.append(f"Host: {', '.join(f.affected_hosts[:3])}")

        table.add_row(
            f"[{style}]{f.severity.upper()}[/{style}]",
            f.rule_id,
            f.title,
            f"{f.mitre_id}\n[dim]{f.mitre_name}[/dim]",
            "\n".join(affected) or "—",
            f"{f.confidence * 100:.0f}%",
        )

    console.print(table)


def _print_score_panel(incident_score):
    style = SEVERITY_COLORS.get(incident_score.severity.lower(), "white")
    console.print(Panel(
        f"[bold]Score:[/bold] {incident_score.score}/100\n"
        f"[bold]Severity:[/bold] [{style}]{incident_score.severity}[/{style}]\n"
        f"[bold]Findings:[/bold] {incident_score.finding_count} "
        f"({incident_score.critical_findings} critical, {incident_score.high_findings} high)\n\n"
        f"{incident_score.summary}",
        title="Incident Severity Score",
        border_style="cyan",
    ))


def _print_actions_table(actions):
    if not actions:
        return
    table = Table(title="Recommended Response Actions", box=box.ROUNDED, show_lines=True)
    table.add_column("Priority", justify="center")
    table.add_column("Category")
    table.add_column("Action", overflow="fold")
    table.add_column("Target")

    prio_style = {"immediate": "bold white on red", "high": "bold red", "medium": "bold yellow", "low": "green"}
    for a in actions:
        style = prio_style.get(a.priority, "white")
        table.add_row(
            f"[{style}]{a.priority.upper()}[/{style}]",
            a.category,
            a.action,
            a.target,
        )
    console.print(table)


def _run_pipeline(file_path: str, enrich_iocs: bool = False):
    """Shared pipeline: parse → detect → score → respond → (optional enrich)."""
    normalizer = LogNormalizer()
    events = normalizer.parse_file(file_path)

    engine = DetectionEngine()
    findings = engine.run(events)

    ioc_results = []
    if enrich_iocs:
        intel = ThreatIntelEngine()
        unique_ips = sorted({ip for f in findings for ip in f.affected_ips})
        for ip in unique_ips[:25]:  # cap to avoid runaway API usage
            ioc_results.append(intel.enrich(ip))

    scorer = IncidentScorer()
    incident_score = scorer.score(findings, ioc_results)

    responder = ResponseEngine()
    actions = responder.generate(findings, incident_score)

    return events, findings, ioc_results, incident_score, actions


# ===========================================================================
# CLI GROUP
# ===========================================================================

@click.group()
@click.version_option(version="1.0.0", prog_name="SOCGuard Pro")
def cli():
    """
    \b
    SOCGuard Pro — SOC Detection, Threat Intelligence & Incident Response CLI

    A production-grade SOC utility for log analysis, attack detection,
    IOC enrichment, incident scoring, and automated reporting.

    \b
    Examples:
      socguard scan --file samples/auth.log
      socguard monitor --file /var/log/auth.log
      socguard enrich --ioc samples/iocs.txt
      socguard report --input results.json --format html
      socguard score --file samples/auth.log
    """
    pass


# ===========================================================================
# SCAN COMMAND
# ===========================================================================

@cli.command()
@click.option("--file", "-f", "file_path", required=True, type=click.Path(exists=True),
              help="Path to log file to analyze.")
@click.option("--enrich/--no-enrich", default=False,
              help="Enrich detected IPs with threat intelligence (VirusTotal/AbuseIPDB simulated or live).")
@click.option("--output", "-o", type=click.Path(), default=None,
              help="Save raw scan results as JSON (for use with 'socguard report').")
@click.option("--quiet", "-q", is_flag=True, help="Suppress banner and tables; print JSON only.")
def scan(file_path, enrich, output, quiet):
    """Analyze a log file for security threats and generate findings."""
    if not quiet:
        _banner()
        console.print(f"[bold]Scanning:[/bold] {file_path}\n")

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console, disable=quiet) as progress:
        task = progress.add_task("Parsing logs...", total=None)
        events, findings, ioc_results, incident_score, actions = _run_pipeline(file_path, enrich_iocs=enrich)
        progress.update(task, description="Analysis complete.")

    if quiet:
        result = {
            "metadata": {
                "source_file": file_path,
                "total_events": len(events),
                "generated_at": datetime.utcnow().isoformat() + "Z",
            },
            "events_analyzed": len(events),
            "findings": [f.to_dict() for f in findings],
            "incident_score": incident_score.to_dict(),
            "ioc_enrichment": ioc_results,
            "recommended_actions": [a.to_dict() for a in actions],
        }
        if output:
            Path(output).write_text(json.dumps(result, indent=2, default=str))
        click.echo(json.dumps(result, indent=2, default=str))
        return

    console.print(f"[bold]Events parsed:[/bold] {len(events)}\n")
    _print_findings_table(findings)
    console.print()
    _print_score_panel(incident_score)
    console.print()
    _print_actions_table(actions)

    if enrich and ioc_results:
        console.print()
        table = Table(title="IOC Enrichment Results", box=box.ROUNDED)
        table.add_column("IOC")
        table.add_column("Type")
        table.add_column("Score", justify="right")
        table.add_column("Risk", justify="center")
        table.add_column("Verdict")
        for ioc in ioc_results:
            if "error" in ioc:
                continue
            style = RISK_COLORS.get(ioc["risk_level"], "white")
            table.add_row(
                ioc["ioc"], ioc["type"], f"{ioc['aggregate_score']}/100",
                f"[{style}]{ioc['risk_level'].upper()}[/{style}]", ioc["verdict"].upper(),
            )
        console.print(table)

    if output:
        result = {
            "metadata": {
                "source_file": file_path,
                "total_events": len(events),
                "generated_at": datetime.utcnow().isoformat() + "Z",
            },
            "findings": [f.to_dict() for f in findings],
            "incident_score": incident_score.to_dict(),
            "ioc_enrichment": ioc_results,
            "recommended_actions": [a.to_dict() for a in actions],
        }
        Path(output).write_text(json.dumps(result, indent=2, default=str))
        console.print(f"\n[green]✓ Results saved to {output}[/green]")


# ===========================================================================
# SCORE COMMAND
# ===========================================================================

@cli.command()
@click.option("--file", "-f", "file_path", required=True, type=click.Path(exists=True),
              help="Path to log file to score.")
@click.option("--enrich/--no-enrich", default=False, help="Include IOC enrichment in scoring.")
def score(file_path, enrich):
    """Compute an overall incident severity score (0-100) for a log file."""
    _banner()
    console.print(f"[bold]Scoring:[/bold] {file_path}\n")

    events, findings, ioc_results, incident_score, actions = _run_pipeline(file_path, enrich_iocs=enrich)

    console.print(f"[bold]Events parsed:[/bold] {len(events)}")
    console.print(f"[bold]Findings:[/bold] {len(findings)}\n")
    _print_score_panel(incident_score)

    console.print("\n[bold]Score Breakdown:[/bold]")
    table = Table(box=box.SIMPLE)
    table.add_column("Factor")
    table.add_column("Points", justify="right")
    for k, v in incident_score.factors.items():
        table.add_row(k.replace("_", " ").title(), str(v))
    console.print(table)


# ===========================================================================
# ENRICH COMMAND
# ===========================================================================

@cli.command()
@click.option("--ioc", "-i", "ioc_input", required=True,
              help="IOC value, comma-separated list, or path to a file containing IOCs (one per line).")
@click.option("--output", "-o", type=click.Path(), default=None, help="Save enrichment results as JSON.")
def enrich(ioc_input, output):
    """Enrich one or more IOCs (IPs, domains, hashes) with threat intelligence."""
    _banner()

    iocs = []
    p = Path(ioc_input)
    if p.exists() and p.is_file():
        iocs = [line.strip() for line in p.read_text().splitlines() if line.strip() and not line.startswith("#")]
        console.print(f"[bold]Loaded {len(iocs)} IOC(s) from {ioc_input}[/bold]\n")
    else:
        iocs = [v.strip() for v in ioc_input.split(",") if v.strip()]

    intel = ThreatIntelEngine()
    results = []

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console) as progress:
        task = progress.add_task(f"Enriching {len(iocs)} IOC(s)...", total=len(iocs))
        for ioc_val in iocs:
            results.append(intel.enrich(ioc_val))
            progress.advance(task)

    table = Table(title="Threat Intelligence Enrichment", box=box.ROUNDED, show_lines=True)
    table.add_column("IOC")
    table.add_column("Type")
    table.add_column("Score", justify="right")
    table.add_column("Risk", justify="center")
    table.add_column("Verdict")
    table.add_column("Top Source Detail", overflow="fold")

    for r in results:
        if "error" in r:
            table.add_row(r["ioc"], "unknown", "—", "—", "ERROR", r["error"])
            continue
        style = RISK_COLORS.get(r["risk_level"], "white")
        top_source = r["sources"][0] if r["sources"] else {}
        detail = top_source.get("details", {}).get("description", "—")
        table.add_row(
            r["ioc"], r["type"], f"{r['aggregate_score']}/100",
            f"[{style}]{r['risk_level'].upper()}[/{style}]",
            r["verdict"].upper(), str(detail),
        )

    console.print(table)

    if output:
        Path(output).write_text(json.dumps(results, indent=2, default=str))
        console.print(f"\n[green]✓ Enrichment results saved to {output}[/green]")


# ===========================================================================
# REPORT COMMAND
# ===========================================================================

@cli.command()
@click.option("--input", "-i", "input_path", type=click.Path(exists=True), default=None,
              help="Path to a JSON results file from 'socguard scan --output'.")
@click.option("--file", "-f", "file_path", type=click.Path(exists=True), default=None,
              help="Alternatively, point directly at a raw log file to scan + report in one step.")
@click.option("--format", "-fmt", "fmt", type=click.Choice(["txt", "json", "html", "all"]), default="all",
              help="Output report format(s).")
@click.option("--enrich/--no-enrich", default=False, help="Include IOC enrichment (when scanning from --file).")
@click.option("--out-dir", "-d", type=click.Path(), default="reports", help="Directory to write reports to.")
def report(input_path, file_path, fmt, enrich, out_dir):
    """Generate a SOC incident report (txt/json/html) from scan results or a log file."""
    _banner()

    if not input_path and not file_path:
        console.print("[red]✗ You must provide either --input (JSON results) or --file (raw log).[/red]")
        sys.exit(1)

    os.makedirs(out_dir, exist_ok=True)

    if input_path:
        data = json.loads(Path(input_path).read_text())
        findings = [_finding_from_dict(d) for d in data.get("findings", [])]
        from socguard.scoring.incident import IncidentScore
        sc_data = data.get("incident_score", {})
        incident_score = IncidentScore(
            score=sc_data.get("score", 0),
            severity=sc_data.get("severity", "Low"),
            factors=sc_data.get("factors", {}),
            summary=sc_data.get("summary", ""),
            finding_count=sc_data.get("finding_count", 0),
            critical_findings=sc_data.get("critical_findings", 0),
            high_findings=sc_data.get("high_findings", 0),
        )
        from socguard.detection.response import ResponseAction
        actions = [
            ResponseAction(
                action=a["action"], priority=a["priority"],
                category=a["category"], target=a["target"], rationale=a["rationale"],
            )
            for a in data.get("recommended_actions", [])
        ]
        ioc_results = data.get("ioc_enrichment", [])
        source_file = data.get("metadata", {}).get("source_file", input_path)
        total_events = data.get("metadata", {}).get("total_events", 0)
    else:
        console.print(f"[bold]Scanning:[/bold] {file_path}\n")
        events, findings, ioc_results, incident_score, actions = _run_pipeline(file_path, enrich_iocs=enrich)
        source_file = file_path
        total_events = len(events)

    gen = ReportGenerator(
        findings=findings,
        incident_score=incident_score,
        response_actions=actions,
        ioc_results=ioc_results,
        source_file=source_file,
        total_events=total_events,
    )

    base_name = Path(source_file).stem
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    outputs = []

    if fmt in ("txt", "all"):
        path = os.path.join(out_dir, f"{base_name}_report_{timestamp}.txt")
        gen.to_txt(path)
        outputs.append(path)
    if fmt in ("json", "all"):
        path = os.path.join(out_dir, f"{base_name}_report_{timestamp}.json")
        gen.to_json(path)
        outputs.append(path)
    if fmt in ("html", "all"):
        path = os.path.join(out_dir, f"{base_name}_report_{timestamp}.html")
        gen.to_html(path)
        outputs.append(path)

    console.print(f"[bold]Findings:[/bold] {len(findings)}  |  [bold]Severity:[/bold] {incident_score.severity} ({incident_score.score}/100)\n")
    for o in outputs:
        console.print(f"[green]✓ Report generated:[/green] {o}")


def _finding_from_dict(d: dict) -> Finding:
    """Reconstruct a Finding object from its serialized dict form."""
    from dateutil import parser as dtparser
    tl = d.get("timeline", {})
    first_seen = dtparser.parse(tl["first_seen"]) if tl.get("first_seen") else None
    last_seen = dtparser.parse(tl["last_seen"]) if tl.get("last_seen") else None
    mitre = d.get("mitre", {})
    affected = d.get("affected", {})
    return Finding(
        rule_id=d.get("rule_id", ""),
        title=d.get("title", ""),
        description=d.get("description", ""),
        severity=d.get("severity", "low"),
        confidence=d.get("confidence", 0.5),
        mitre_id=mitre.get("id", "T0000"),
        mitre_name=mitre.get("name", "Unknown"),
        mitre_tactic=mitre.get("tactic", "Unknown"),
        affected_ips=affected.get("ips", []),
        affected_users=affected.get("users", []),
        affected_hosts=affected.get("hosts", []),
        evidence=d.get("evidence", []),
        recommendations=d.get("recommendations", []),
        first_seen=first_seen,
        last_seen=last_seen,
        event_count=d.get("event_count", 0),
    )


# ===========================================================================
# MONITOR COMMAND (real-time)
# ===========================================================================

@cli.command()
@click.option("--file", "-f", "file_path", required=True, type=click.Path(exists=True),
              help="Path to log file to monitor in real time (like tail -f).")
@click.option("--interval", type=float, default=1.0, help="Polling interval in seconds.")
@click.option("--enrich/--no-enrich", default=False, help="Enrich newly-detected IPs with threat intel.")
def monitor(file_path, interval, enrich):
    """Continuously monitor a log file and alert on detected attacks in real time."""
    _banner()
    console.print(f"[bold]Monitoring:[/bold] {file_path}  [dim](Ctrl+C to stop)[/dim]\n")

    normalizer = LogNormalizer()
    engine = DetectionEngine()
    responder = ResponseEngine()
    scorer = IncidentScorer()
    intel = ThreatIntelEngine() if enrich else None

    seen_finding_keys = set()
    buffer_events = []

    try:
        with open(file_path, "r", errors="replace") as f:
            f.seek(0, os.SEEK_END)
            console.print("[dim]Watching for new log entries...[/dim]\n")
            while True:
                line = f.readline()
                if not line:
                    time.sleep(interval)
                    continue

                fmt = normalizer.detect_format([line.strip()])
                parsed = normalizer.parse_lines([line], fmt if fmt != "unknown" else "linux_auth")
                if not parsed:
                    continue
                buffer_events.extend(parsed)

                # Keep a rolling window of recent events for context-based detections
                if len(buffer_events) > 5000:
                    buffer_events = buffer_events[-5000:]

                findings = engine.run(buffer_events)

                new_findings = []
                for fnd in findings:
                    key = (fnd.rule_id, tuple(sorted(fnd.affected_ips)), tuple(sorted(fnd.affected_users)))
                    if key not in seen_finding_keys:
                        seen_finding_keys.add(key)
                        new_findings.append(fnd)

                for fnd in new_findings:
                    style = SEVERITY_COLORS.get(fnd.severity, "white")
                    timestamp_str = datetime.utcnow().strftime("%H:%M:%S")
                    console.print(
                        f"[{style}][{timestamp_str}] ALERT [{fnd.severity.upper()}][/{style}] "
                        f"{fnd.title}  (MITRE {fnd.mitre_id} — {fnd.mitre_name})"
                    )
                    console.print(f"    {fnd.description}")
                    if fnd.affected_ips:
                        console.print(f"    [dim]IPs:[/dim] {', '.join(fnd.affected_ips)}")
                    if fnd.affected_users:
                        console.print(f"    [dim]Users:[/dim] {', '.join(fnd.affected_users)}")

                    # Show top response action
                    incident_score = scorer.score([fnd])
                    actions = responder.generate([fnd], incident_score)
                    if actions:
                        console.print(f"    [bold cyan]→ Recommended:[/bold cyan] {actions[0].action}")

                    # Optional live enrichment
                    if intel and fnd.affected_ips:
                        for ip in fnd.affected_ips[:2]:
                            ioc = intel.enrich(ip)
                            risk_style = RISK_COLORS.get(ioc["risk_level"], "white")
                            console.print(
                                f"    [dim]Enrichment[/dim] {ip}: "
                                f"[{risk_style}]{ioc['risk_level'].upper()}[/{risk_style}] "
                                f"({ioc['aggregate_score']}/100, {ioc['verdict']})"
                            )
                    console.print()

    except KeyboardInterrupt:
        console.print("\n[yellow]Monitoring stopped.[/yellow]")
        if seen_finding_keys:
            console.print(f"[bold]Total unique findings detected this session:[/bold] {len(seen_finding_keys)}")


if __name__ == "__main__":
    cli()
