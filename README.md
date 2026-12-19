# Vulnerability and IR Report Generator

A command line tool that turns vulnerability scanner exports into prioritized remediation reports. It reads Nessus-style CSV and Qualys-style JSON exports, enriches each CVE with CISA Known Exploited Vulnerabilities (KEV) and EPSS data, ranks findings by risk, groups remediation work by owner, and writes both a Markdown report and a formatted Word (`.docx`) executive report.

## Architecture

```mermaid
flowchart LR
    N[Nessus CSV export] --> P["vuln_reporter/models.py<br/>format detection and parsing"]
    Q[Qualys JSON export] --> P
    G[Generic CSV or JSON export] --> P
    A["Asset inventory CSV<br/>owner, criticality, internet facing"] --> D["Deduplicate findings<br/>and drop informational items"]
    P --> D
    K[data/cisa_kev_snapshot.json] --> I[vuln_reporter/intel.py]
    EP[data/epss_snapshot.csv] --> I
    LIVE["--live: CISA KEV feed<br/>and FIRST EPSS API"] -.-> I
    D --> S["vuln_reporter/scoring.py<br/>CVSS, EPSS, KEV, ransomware, exposure"]
    I --> S
    S --> PR["Priority P1 to P4<br/>with remediation targets"]
    PR --> O[Group remediation by owner]
    O --> MD[vuln_reporter/markdown_report.py]
    O --> DX[vuln_reporter/docx_report.py]
    MD --> MR[vulnerability_report.md]
    DX --> WR[vulnerability_report.docx]
```

## Features

- Parses Nessus CSV, Qualys JSON, and generic CSV/JSON scan exports, with automatic format detection
- Extracts one or more CVEs per finding
- Enriches findings from local KEV and EPSS snapshots, with optional live refresh from the CISA KEV feed and the FIRST EPSS API (falls back to local data if the network is unavailable)
- Adds asset owner, criticality, and internet exposure from an optional asset inventory
- Removes duplicate findings across multiple scan files
- Produces a Markdown report and a Word executive report with summary tables, KEV findings, top findings, and remediation plans per owner

## Layout

```
vuln_reporter/
  models.py           scan parsers and finding model
  intel.py            KEV and EPSS loaders, optional live fetch
  scoring.py          prioritization engine and owner grouping
  markdown_report.py  Markdown renderer
  docx_report.py      Word report writer (python-docx)
  cli.py              command line interface
data/
  cisa_kev_snapshot.json
  epss_snapshot.csv
samples/
  nessus_scan.csv
  qualys_scan.json
  asset_inventory.csv
  reports/            reports generated from the sample scans
tests/
```

## Quickstart

```bash
pip install -r requirements.txt

python -m vuln_reporter samples/nessus_scan.csv samples/qualys_scan.json \
  --assets samples/asset_inventory.csv \
  --output-dir reports \
  --report-date 2026-12-15
```

Sample run:

```
Findings analyzed: 17
Assets affected: 9
  P1: 8
  P2: 1
  P3: 1
  P4: 7
KEV listed findings: 7
Remediation owners:
  Application Platform: 4
  Infrastructure: 5
  Network Engineering: 2
  Web Services: 2
  Database Administration: 2
  End User Computing: 2
Note: CISA KEV snapshot: cisa_kev_snapshot.json (10 entries)
Note: EPSS snapshot: epss_snapshot.csv (14 scores)
Markdown report: reports/vulnerability_report.md
Word report: reports/vulnerability_report.docx
```

Refresh intelligence from live feeds:

```bash
python -m vuln_reporter samples/nessus_scan.csv --live --output-dir reports
```

## Options

| Option | Default | Purpose |
| --- | --- | --- |
| `scans` | required | One or more scan exports (`.csv` or `.json`) |
| `--format` | `auto` | `nessus`, `qualys`, `generic`, or `auto` |
| `--assets` | none | Asset inventory CSV with `host`, `hostname`, `owner`, `criticality`, `internet_facing` |
| `--kev` | `data/cisa_kev_snapshot.json` | Local KEV catalog |
| `--epss` | `data/epss_snapshot.csv` | Local EPSS scores |
| `--live` | off | Refresh KEV and EPSS from live feeds |
| `--output-dir` | `reports` | Output directory |
| `--report-name` | `vulnerability_report` | Base name of report files |
| `--report-date` | today | Date printed on the report |
| `--include-info` | off | Include informational scanner findings |
| `--no-docx` | off | Write only the Markdown report |

## Prioritization methodology

Each finding gets a score from 0 to 100:

1. **Base score** = 60% x (CVSS / 10) + 40% x EPSS probability. When a finding has several CVEs, the highest EPSS score is used.
2. **Asset criticality** scales the base score: critical 1.00, high 0.85, medium 0.65, low 0.45, and 0.65 when unknown.
3. **Known exploitation**: if any CVE is in the CISA KEV catalog, the score is raised to at least 85 and increased by 5.
4. **Additional risk**: known ransomware campaign use and internet exposure each add 5 points.

| Priority | Rule | Remediation target |
| --- | --- | --- |
| P1 | KEV listed or score >= 85 | 7 days |
| P2 | Score 65 to 84.9 | 14 days |
| P3 | Score 40 to 64.9 | 30 days |
| P4 | Score below 40, or informational | 90 days |

## Sample report preview

# Vulnerability Remediation Report

- Report date: 2026-12-15
- Findings: 17
- Affected assets: 9
- Known exploited (CISA KEV): 7

## Executive Summary

The scan identified 17 findings across 9 assets. 8 finding(s) are rated P1 and should be remediated within 7 days, including 7 finding(s) tied to vulnerabilities listed in the CISA Known Exploited Vulnerabilities catalog.

| Priority | Findings | Remediation target |
| --- | --- | --- |
| P1 | 8 | 7 days |
| P2 | 1 | 14 days |
| P3 | 1 | 30 days |
| P4 | 7 | 90 days |

| Scanner severity | Findings |
| --- | --- |
| Critical | 8 |
| High | 4 |
| Medium | 4 |
| Low | 1 |
| Info | 0 |

| Priority | Score | Asset | Vulnerability | CVE | CVSS | EPSS | KEV | Owner | Factors |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| P1 | 100.0 | vpn-gw.lab.examplecorp.com (10.20.1.5) | Citrix NetScaler ADC and Gateway Information Disclosure | CVE-2023-4966 | 9.4 | 0.943 | Yes (ransomware) | Network Engineering | CVSS 9.4; EPSS 0.943; Listed in CISA KEV; Known ransomware campaign use; Internet facing; Asset criticality critical |
| P1 | 100.0 | vpn-gw.lab.examplecorp.com (10.20.1.5) | Citrix ADC and Citrix Gateway Authentication Bypass | CVE-2023-3519 | 9.8 | 0.969 | Yes | Network Engineering | CVSS 9.8; EPSS 0.969; Listed in CISA KEV; Internet facing; Asset criticality critical |
| P1 | 100.0 | app01.lab.examplecorp.com (10.20.4.15) | Apache Log4j Unsupported Version Detection | CVE-2021-44228 | 10.0 | 0.976 | Yes (ransomware) | Application Platform | CVSS 10.0; EPSS 0.976; Listed in CISA KEV; Known ransomware campaign use; Internet facing; Asset criticality critical |
| P1 | 100.0 | portal01.lab.examplecorp.com (10.20.4.22) | Spring Framework RCE (Spring4Shell) | CVE-2022-22965 | 9.8 | 0.972 | Yes | Application Platform | CVSS 9.8; EPSS 0.972; Listed in CISA KEV; Internet facing; Asset criticality high |
| P1 | 100.0 | web02.lab.examplecorp.com (10.20.5.18) | Apache HTTP Server Path Traversal and RCE | CVE-2021-41773, CVE-2021-42013 | 9.8 | 0.956 | Yes | Web Services | CVSS 9.8; EPSS 0.956; Listed in CISA KEV; Internet facing; Asset criticality high |
| P1 | 100.0 | fs01.lab.examplecorp.com (10.20.8.31) | MS17-010: Security Update for Microsoft Windows SMB Server | CVE-2017-0144 | 9.3 | 0.975 | Yes (ransomware) | Infrastructure | CVSS 9.3; EPSS 0.975; Listed in CISA KEV; Known ransomware campaign use; Asset criticality high |
| P1 | 97.3 | jump02.lab.examplecorp.com (10.20.9.12) | Windows Print Spooler RCE (PrintNightmare) | CVE-2021-34527 | 8.8 | 0.966 | Yes (ransomware) | Infrastructure | CVSS 8.8; EPSS 0.966; Listed in CISA KEV; Known ransomware campaign use; Asset criticality high |
| P1 | 93.4 | db02.lab.examplecorp.com (10.20.8.44) | MS12-020: Vulnerabilities in Remote Desktop Could Allow Remote Code Execution | CVE-2012-0002 | 9.3 | 0.941 | No | Database Administration | CVSS 9.3; EPSS 0.941; Asset criticality critical |
| P2 | 82.8 | ftp01.lab.examplecorp.com (10.20.6.40) | ProFTPD 1.3.2rc3 Telnet IAC Processing Overflow | CVE-2010-4221 | 10.0 | 0.812 | No | Infrastructure | CVSS 10.0; EPSS 0.812; Asset criticality medium |
| P3 | 56.2 | portal01.lab.examplecorp.com (10.20.4.22) | SSL/TLS Diffie-Hellman Modulus <= 1024 Bits (Logjam) | CVE-2016-2183 | 7.5 | 0.216 | No | Application Platform | CVSS 7.5; EPSS 0.216; Internet facing; Asset criticality high |

The full Markdown report and the Word executive report are in [`samples/reports/`](samples/reports/).

## Intelligence snapshots

`data/cisa_kev_snapshot.json` follows the public CISA KEV catalog structure and `data/epss_snapshot.csv` follows the EPSS CSV format. They are reduced lab snapshots for offline runs and tests. For current data, use `--live` or replace the snapshots with fresh downloads.

## Sample data

Hosts, owners, and scan results in `samples/` are synthetic and use the reserved `examplecorp.com` domain. CVE identifiers refer to publicly documented vulnerabilities.

## Tests

```bash
python -m pytest -v
```

## CI

`.github/workflows/ci.yml` runs the tests on Python 3.10 and 3.12 and generates reports from the sample scans.

## License

MIT
