"""Command line interface for the vulnerability report generator."""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from datetime import date
from pathlib import Path

from . import __version__
from .intel import load_intel
from .markdown_report import render_markdown
from .models import Finding, InputError, load_scan
from .scoring import group_by_owner, score_all

ROOT = Path(__file__).resolve().parents[1]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vuln_reporter",
        description="Prioritize vulnerability scan results with CISA KEV and EPSS data and generate "
                    "Markdown and Word remediation reports.",
    )
    parser.add_argument("scans", nargs="+", type=Path, help="Scan exports (.csv or .json, Nessus/Qualys style)")
    parser.add_argument("--format", choices=["auto", "nessus", "qualys", "generic"], default="auto",
                        help="Scanner export format (default: auto-detect)")
    parser.add_argument("--assets", type=Path, help="Optional asset inventory CSV with owner and criticality")
    parser.add_argument("--kev", type=Path, default=ROOT / "data" / "cisa_kev_snapshot.json",
                        help="Local CISA KEV catalog snapshot (JSON)")
    parser.add_argument("--epss", type=Path, default=ROOT / "data" / "epss_snapshot.csv",
                        help="Local EPSS scores snapshot (CSV)")
    parser.add_argument("--live", action="store_true", help="Refresh KEV and EPSS from live feeds, falling back to local snapshots")
    parser.add_argument("--output-dir", type=Path, default=Path("reports"), help="Directory for generated reports")
    parser.add_argument("--report-name", default="vulnerability_report", help="Base name for report files")
    parser.add_argument("--report-date", help="Report date (YYYY-MM-DD); defaults to today")
    parser.add_argument("--title", default="Vulnerability Remediation Report", help="Report title")
    parser.add_argument("--include-info", action="store_true", help="Include informational scanner findings")
    parser.add_argument("--no-docx", action="store_true", help="Skip the Word report")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def apply_asset_inventory(findings: list[Finding], path: Path) -> None:
    import csv

    if not path.is_file():
        raise InputError(f"asset inventory not found: {path}")
    inventory = {}
    with path.open(newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            row = {str(k).strip().lower(): (v or "").strip() for k, v in row.items()}
            for key in (row.get("host"), row.get("hostname"), row.get("ip")):
                if key:
                    inventory[key.lower()] = row
    for finding in findings:
        asset = inventory.get(finding.host.lower()) or inventory.get(finding.hostname.lower())
        if not asset:
            continue
        finding.owner = finding.owner or asset.get("owner", "")
        finding.asset_criticality = finding.asset_criticality or asset.get("criticality", "").lower()
        if not finding.internet_facing:
            finding.internet_facing = asset.get("internet_facing", "").lower() in {"true", "yes", "y", "1"}
        if asset.get("hostname") and finding.hostname == finding.host:
            finding.hostname = asset["hostname"]


def deduplicate(findings: list[Finding]) -> list[Finding]:
    seen = set()
    unique = []
    for f in findings:
        key = (f.host, f.plugin_id or f.name, f.port, tuple(f.cves))
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    return unique


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        findings: list[Finding] = []
        for scan in args.scans:
            findings.extend(load_scan(scan, args.format))
        if args.assets:
            apply_asset_inventory(findings, args.assets)
        report_date = date.fromisoformat(args.report_date) if args.report_date else date.today()
    except (InputError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings = deduplicate(findings)
    if not args.include_info:
        findings = [f for f in findings if f.severity != "info"]
    if not findings:
        print("error: no findings to report", file=sys.stderr)
        return 2

    cves = sorted({c for f in findings for c in f.cves})
    intel, notes = load_intel(args.kev, args.epss, live=args.live, cves=cves)
    if not args.live:
        notes.append(f"CISA KEV snapshot: {args.kev.name} ({len(intel.kev)} entries)")
        notes.append(f"EPSS snapshot: {args.epss.name} ({len(intel.epss)} scores)")

    scored = score_all(findings, intel)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    md_path = args.output_dir / f"{args.report_name}.md"
    md_path.write_text(render_markdown(scored, report_date, args.title, notes), encoding="utf-8")

    docx_path = None
    if not args.no_docx:
        from .docx_report import write_docx
        docx_path = args.output_dir / f"{args.report_name}.docx"
        write_docx(scored, docx_path, report_date, args.title)

    counts = Counter(s.priority for s in scored)
    print(f"Findings analyzed: {len(scored)}")
    print(f"Assets affected: {len({s.finding.host for s in scored})}")
    for p in ("P1", "P2", "P3", "P4"):
        print(f"  {p}: {counts.get(p, 0)}")
    print(f"KEV listed findings: {sum(1 for s in scored if s.kev)}")
    print("Remediation owners:")
    for owner, items in group_by_owner(scored).items():
        print(f"  {owner}: {len(items)}")
    for note in notes:
        print(f"Note: {note}")
    print(f"Markdown report: {md_path}")
    if docx_path:
        print(f"Word report: {docx_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
