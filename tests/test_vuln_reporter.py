"""Tests for the vulnerability report generator."""

import json
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest
from docx import Document

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vuln_reporter.cli import apply_asset_inventory, deduplicate  # noqa: E402
from vuln_reporter.docx_report import write_docx  # noqa: E402
from vuln_reporter.intel import ThreatIntel, load_epss, load_intel, load_kev, parse_epss_csv  # noqa: E402
from vuln_reporter.markdown_report import render_markdown  # noqa: E402
from vuln_reporter.models import Finding, InputError, extract_cves, load_scan, normalize_severity  # noqa: E402
from vuln_reporter.scoring import group_by_owner, score_all, score_finding  # noqa: E402

SAMPLES = ROOT / "samples"


@pytest.fixture
def intel():
    return ThreatIntel(load_kev(ROOT / "data" / "cisa_kev_snapshot.json"), load_epss(ROOT / "data" / "epss_snapshot.csv"))


@pytest.fixture
def findings():
    items = load_scan(SAMPLES / "nessus_scan.csv") + load_scan(SAMPLES / "qualys_scan.json")
    apply_asset_inventory(items, SAMPLES / "asset_inventory.csv")
    return [f for f in deduplicate(items) if f.severity != "info"]


# ------------------------------------------------------------------- parsing

def test_nessus_csv_parsed():
    items = load_scan(SAMPLES / "nessus_scan.csv")
    assert len(items) == 12
    log4j = next(f for f in items if f.plugin_id == "156032")
    assert log4j.source == "nessus"
    assert log4j.cves == ["CVE-2021-44228"]
    assert log4j.cvss == 10.0
    assert log4j.severity == "critical"
    assert log4j.hostname == "app01.lab.examplecorp.com"


def test_qualys_json_parsed():
    items = load_scan(SAMPLES / "qualys_scan.json")
    assert len(items) == 6
    apache = next(f for f in items if f.plugin_id == "38739")
    assert apache.source == "qualys"
    assert apache.cves == ["CVE-2021-41773", "CVE-2021-42013"]
    assert apache.severity == "critical"


def test_severity_normalization():
    assert normalize_severity("None") == "info"
    assert normalize_severity("4") == "critical"
    assert normalize_severity("", 7.5) == "high"
    assert normalize_severity("Moderate") == "info"


def test_extract_cves_deduplicates():
    assert extract_cves("cve-2021-44228, CVE-2021-44228", ["CVE-2017-0144"]) == ["CVE-2021-44228", "CVE-2017-0144"]


def test_missing_scan_raises(tmp_path):
    with pytest.raises(InputError):
        load_scan(tmp_path / "missing.csv")


def test_asset_inventory_enriches_owner(findings):
    vpn = next(f for f in findings if f.host == "10.20.1.5")
    assert vpn.owner == "Network Engineering"
    assert vpn.asset_criticality == "critical"
    assert vpn.internet_facing


def test_deduplicate_across_scans():
    f = Finding(host="10.0.0.1", hostname="a", plugin_id="1", name="x", severity="low", cvss=2.0)
    assert len(deduplicate([f, f])) == 1


# -------------------------------------------------------------- intelligence

def test_kev_snapshot_loaded(intel):
    assert intel.is_kev("cve-2021-44228")
    assert intel.kev_entry("CVE-2021-44228").known_ransomware
    assert not intel.is_kev("CVE-2010-4221")


def test_epss_comment_header_skipped():
    scores = parse_epss_csv("#model_version:x\ncve,epss,percentile\nCVE-2020-0001,0.5,0.9\n")
    assert scores["CVE-2020-0001"].epss == 0.5


def test_offline_intel_notes():
    loaded, notes = load_intel(ROOT / "data" / "cisa_kev_snapshot.json", ROOT / "data" / "epss_snapshot.csv")
    assert len(loaded.kev) == 10 and notes == []


# ------------------------------------------------------------------- scoring

def test_kev_finding_is_p1(intel):
    f = Finding(host="h", hostname="h", plugin_id="1", name="log4j", severity="critical", cvss=10.0,
                cves=["CVE-2021-44228"], asset_criticality="low")
    scored = score_finding(f, intel)
    assert scored.priority == "P1" and scored.kev and scored.ransomware
    assert scored.sla_days == 7


def test_low_risk_finding_is_p4(intel):
    f = Finding(host="h", hostname="h", plugin_id="2", name="icmp", severity="low", cvss=2.1,
                cves=["CVE-1999-0524"], asset_criticality="low")
    assert score_finding(f, intel).priority == "P4"


def test_high_cvss_high_epss_without_kev_is_p1(intel):
    f = Finding(host="h", hostname="h", plugin_id="3", name="rdp", severity="critical", cvss=9.3,
                cves=["CVE-2012-0002"], asset_criticality="critical")
    scored = score_finding(f, intel)
    assert not scored.kev and scored.priority == "P1"


def test_asset_criticality_changes_score(intel):
    base = dict(host="h", hostname="h", plugin_id="4", name="logjam", severity="high", cvss=7.5, cves=["CVE-2016-2183"])
    critical = score_finding(Finding(**base, asset_criticality="critical"), intel)
    low = score_finding(Finding(**base, asset_criticality="low"), intel)
    assert critical.score > low.score


def test_internet_exposure_adds_points(intel):
    base = dict(host="h", hostname="h", plugin_id="5", name="rc4", severity="medium", cvss=4.3, cves=["CVE-2013-2566"])
    exposed = score_finding(Finding(**base, internet_facing=True), intel)
    internal = score_finding(Finding(**base, internet_facing=False), intel)
    assert round(exposed.score - internal.score, 1) == 5.0


def test_score_is_capped_at_100(intel):
    f = Finding(host="h", hostname="h", plugin_id="6", name="log4j", severity="critical", cvss=10.0,
                cves=["CVE-2021-44228"], asset_criticality="critical", internet_facing=True)
    assert score_finding(f, intel).score == 100.0


def test_results_sorted_by_priority(findings, intel):
    scored = score_all(findings, intel)
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    ranks = [order[s.priority] for s in scored]
    assert ranks == sorted(ranks)
    assert len(scored) == 17


def test_grouping_by_owner(findings, intel):
    groups = group_by_owner(score_all(findings, intel))
    assert set(groups) == {"Application Platform", "Network Engineering", "Web Services", "Infrastructure",
                           "Database Administration", "End User Computing"}
    assert len(groups["Network Engineering"]) == 2


# ------------------------------------------------------------------- reports

def test_markdown_report_content(findings, intel):
    md = render_markdown(score_all(findings, intel), date(2026, 12, 15))
    for text in ("# Vulnerability Remediation Report", "## Executive Summary", "## Prioritized Findings",
                 "## Known Exploited Vulnerabilities", "## Remediation by Owner", "### Network Engineering",
                 "## Prioritization Methodology"):
        assert text in md


def test_docx_report_contains_sections(tmp_path, findings, intel):
    path = tmp_path / "report.docx"
    write_docx(score_all(findings, intel), path, date(2026, 12, 15))
    doc = Document(str(path))
    headings = [p.text for p in doc.paragraphs]
    assert "Executive Summary" in headings
    assert "Remediation Plan by Owner" in headings
    assert len(doc.tables) >= 4
    assert doc.tables[0].rows[1].cells[0].text == "P1"


def run_cli(*args):
    return subprocess.run([sys.executable, "-m", "vuln_reporter", *args], capture_output=True, text=True, cwd=ROOT)


def test_cli_generates_both_reports(tmp_path):
    proc = run_cli("samples/nessus_scan.csv", "samples/qualys_scan.json", "--assets", "samples/asset_inventory.csv",
                   "--output-dir", str(tmp_path), "--report-date", "2026-12-15")
    assert proc.returncode == 0, proc.stderr
    assert "Findings analyzed: 17" in proc.stdout
    assert (tmp_path / "vulnerability_report.md").exists()
    assert (tmp_path / "vulnerability_report.docx").exists()


def test_cli_no_docx_and_bad_input(tmp_path):
    proc = run_cli("samples/qualys_scan.json", "--output-dir", str(tmp_path), "--no-docx")
    assert proc.returncode == 0
    assert not (tmp_path / "vulnerability_report.docx").exists()
    bad = run_cli("does-not-exist.csv", "--output-dir", str(tmp_path))
    assert bad.returncode == 2


def test_sample_reports_exist():
    assert (SAMPLES / "reports" / "sample_vulnerability_report.md").exists()
    assert (SAMPLES / "reports" / "sample_vulnerability_report.docx").exists()
