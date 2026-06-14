# SOCGuard Pro

**SOC Detection, Threat Intelligence & Incident Response CLI**

SOCGuard Pro is a production-style command-line tool for SOC (Security Operations Center) analysts. It parses heterogeneous log sources, detects real-world attack patterns, enriches indicators of compromise (IOCs) with threat intelligence, scores incident severity, and generates analyst-ready incident reports.

---

## Features

- **Multi-source log normalization** — Windows Event Logs (text export), Linux `auth.log`, Apache/Nginx access logs, JSON application logs, and CSV SIEM exports are all normalized into a single internal schema.
- **Advanced detection engine**
  - Brute force detection (IP-based, username-based, adaptive thresholding, sliding time window)
  - Credential stuffing detection (distributed IP → many accounts)
  - Impossible travel detection (geo-distance + time delta analysis)
  - Privilege escalation detection (sudo spikes, group membership changes, sensitive commands)
  - Malware behavior detection (PowerShell encoded commands, temp/AppData execution, suspicious process chains)
  - Successful-compromise detection (failed logins followed by success)
  - Anti-forensics detection (audit log clearing)
- **Threat intelligence enrichment** — VirusTotal-style and AbuseIPDB-style IP/domain/hash reputation scoring, with WHOIS-based domain age analysis. Uses live APIs if `VT_API_KEY` / `ABUSEIPDB_KEY` env vars are set, otherwise falls back to a realistic simulation layer.
- **MITRE ATT&CK mapping** — every finding is mapped to a technique ID, technique name, and tactic.
- **Incident severity scoring** — a weighted 0–100 score across failed logins, successful compromise, malware indicators, privilege escalation, and IOC matches.
- **Automated SOC report generation** — executive summary, timeline, affected assets, attack chain, MITRE mapping, IOC list, and recommended actions, exportable as `.txt`, `.json`, or `.html`.
- **Real-time monitoring mode** — `tail -f`-style continuous log monitoring with instant alerting.
- **Response recommendation engine** — rule-based, prioritized remediation actions (block IP, disable account, reset password, isolate endpoint, escalate).

---

## Installation

```bash
git clone https://github.com/yourusername/socguard-pro.git
cd socguard-pro
pip install -r requirements.txt
pip install -e .
```

After installation, the `socguard` command is available globally. Alternatively, run directly via:

```bash
python main.py <command> [options]
```

---

## Quick Start

```bash
# Scan a log file for threats
socguard scan --file samples/auth.log

# Scan with threat intel enrichment
socguard scan --file samples/auth.log --enrich

# Compute an incident severity score
socguard score --file samples/auth.log

# Enrich a list of IOCs
socguard enrich --ioc samples/iocs.txt

# Generate a full incident report (txt + json + html)
socguard report --file samples/auth.log --format all

# Real-time monitoring (tail -f style)
socguard monitor --file samples/auth.log
```

---

## Command Reference

### `socguard scan`

Analyze a log file and print detection findings, incident score, and recommended actions.

```bash
socguard scan --file auth.log [--enrich] [--output results.json] [--quiet]
```

| Option | Description |
|---|---|
| `--file, -f` | Path to log file (required) |
| `--enrich/--no-enrich` | Enrich detected IPs with threat intelligence |
| `--output, -o` | Save raw JSON results for use with `socguard report` |
| `--quiet, -q` | Output JSON only, no formatted tables |

### `socguard monitor`

Continuously watch a log file (like `tail -f`) and emit real-time alerts as attacks are detected.

```bash
socguard monitor --file /var/log/auth.log [--interval 1.0] [--enrich]
```

### `socguard enrich`

Enrich one or more IOCs (IP, domain, or file hash) with threat intelligence.

```bash
socguard enrich --ioc 185.220.101.45
socguard enrich --ioc "185.220.101.45,malware-c2.example.net"
socguard enrich --ioc samples/iocs.txt --output enrichment.json
```

### `socguard report`

Generate a full SOC incident report from either a previous scan's JSON output or directly from a raw log file.

```bash
socguard report --input results.json --format html
socguard report --file auth.log --format all --out-dir reports/
```

| Option | Description |
|---|---|
| `--input, -i` | JSON results from `socguard scan --output` |
| `--file, -f` | Raw log file (scans + reports in one step) |
| `--format, -fmt` | `txt`, `json`, `html`, or `all` (default: `all`) |
| `--enrich/--no-enrich` | Include IOC enrichment when scanning from `--file` |
| `--out-dir, -d` | Output directory (default: `reports/`) |

### `socguard score`

Compute and display the 0–100 incident severity score with a factor breakdown.

```bash
socguard score --file auth.log [--enrich]
```

---

## Project Structure

```
socguard-pro/
├── socguard/
│   ├── core/           # Log schema + multi-source normalizer
│   ├── detection/       # Detection engine + response recommendations
│   ├── enrichment/       # Threat intelligence (VT/AbuseIPDB/WHOIS)
│   ├── mitre/            # MITRE ATT&CK technique mapping
│   ├── reporting/         # txt/json/html report generation
│   ├── scoring/          # Incident severity scoring
│   └── cli.py            # Click-based CLI entry point
├── samples/              # Sample logs and IOC files
├── tests/                # Unit tests
├── requirements.txt
├── setup.py
├── README.md
└── main.py               # Standalone entry point
```

---

## Live Threat Intelligence (optional)

By default, enrichment uses a realistic **simulation layer** so the tool works out of the box without API keys. To use live data:

```bash
export VT_API_KEY="your_virustotal_api_key"
export ABUSEIPDB_KEY="your_abuseipdb_api_key"
```

When these are set, `socguard enrich` and `--enrich` scans will query the real VirusTotal and AbuseIPDB APIs, falling back to simulation on errors.

---

## MITRE ATT&CK Coverage

| Technique | Name | Tactic |
|---|---|---|
| T1110 | Brute Force | Credential Access |
| T1110.004 | Credential Stuffing | Credential Access |
| T1078 | Valid Accounts | Defense Evasion / Persistence / Initial Access |
| T1098 | Account Manipulation | Persistence |
| T1059 / T1059.001 | Command and Scripting Interpreter / PowerShell | Execution |
| T1055 | Process Injection | Defense Evasion / Privilege Escalation |
| T1548 | Abuse Elevation Control Mechanism | Privilege Escalation |
| T1070.001 | Clear Windows Event Logs | Defense Evasion |

---

## Sample Output

```
╭────────────────────────────────────────────────╮
│ SOCGuard Pro v1.0.0                             │
│ SOC Detection, Threat Intelligence & Incident   │
│ Response CLI                                    │
╰────────────────────────────────────────────────╯
Scanning: samples/auth.log

Events parsed: 35

                     Detection Findings
┏━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┳
┃ Severity  ┃ Rule    ┃ Title                        ┃ MITRE   ┃
┡━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━╇
│ CRITICAL  │ SGP-006 │ Successful Login After...   │ T1078   │
│ CRITICAL  │ SGP-007 │ Audit Log Clearing Detected │ T1070...│
│ HIGH      │ SGP-001 │ Brute Force Login Attack    │ T1110   │
...
```

---

## Testing

```bash
pip install pytest
pytest tests/
```

---

## License

MIT License — see `LICENSE` file.

## Disclaimer

This tool ships with a simulated threat-intelligence layer for demonstration/offline use. For production deployments, configure live API keys (`VT_API_KEY`, `ABUSEIPDB_KEY`) and review all detection thresholds against your environment's baseline before relying on automated response recommendations.
