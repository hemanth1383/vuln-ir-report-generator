"""Executive report writer using python-docx."""

from __future__ import annotations

from collections import Counter
from datetime import date
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor

from .scoring import PRIORITY_ORDER, ScoredFinding, group_by_owner

PRIORITY_COLORS = {"P1": "C00000", "P2": "E36C0A", "P3": "BF8F00", "P4": "548235"}
HEADER_FILL = "1F3864"


def _shade(cell, hex_color: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_color)
    tc_pr.append(shd)


def _header_row(table, headers: list[str]) -> None:
    for cell, text in zip(table.rows[0].cells, headers):
        cell.text = ""
        run = cell.paragraphs[0].add_run(text)
        run.bold = True
        run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
        run.font.size = Pt(9)
        _shade(cell, HEADER_FILL)


def _add_row(table, values: list[str], priority: str | None = None) -> None:
    cells = table.add_row().cells
    for idx, (cell, value) in enumerate(zip(cells, values)):
        cell.text = ""
        run = cell.paragraphs[0].add_run(str(value))
        run.font.size = Pt(9)
        if idx == 0 and priority:
            run.bold = True
            run.font.color.rgb = RGBColor.from_string(PRIORITY_COLORS[priority])


def _table(doc, headers: list[str]):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    _header_row(table, headers)
    return table


def write_docx(scored: list[ScoredFinding], path: Path, report_date: date,
               title: str = "Vulnerability Remediation Report", prepared_by: str = "Security Operations") -> None:
    doc = Document()
    styles = doc.styles["Normal"]
    styles.font.name = "Calibri"
    styles.font.size = Pt(10)

    heading = doc.add_heading(title, level=0)
    heading.alignment = WD_ALIGN_PARAGRAPH.CENTER
    meta = doc.add_paragraph()
    meta.alignment = WD_ALIGN_PARAGRAPH.CENTER
    meta.add_run(f"Report date: {report_date.isoformat()}    |    Prepared by: {prepared_by}").italic = True

    priorities = Counter(s.priority for s in scored)
    hosts = {s.finding.host for s in scored}
    kev_items = [s for s in scored if s.kev]

    doc.add_heading("Executive Summary", level=1)
    doc.add_paragraph(
        f"This report summarizes {len(scored)} vulnerability findings across {len(hosts)} assets. "
        f"{priorities.get('P1', 0)} finding(s) require remediation within 7 days. "
        f"{len(kev_items)} finding(s) involve vulnerabilities confirmed as exploited in the wild "
        f"according to the CISA Known Exploited Vulnerabilities catalog"
        + (f", of which {sum(1 for s in kev_items if s.ransomware)} are linked to known ransomware campaigns."
           if kev_items else ".")
    )

    summary = _table(doc, ["Priority", "Findings", "Remediation target", "Meaning"])
    meaning = {
        "P1": "Actively exploited or very high risk",
        "P2": "High likelihood or impact",
        "P3": "Moderate risk",
        "P4": "Low risk or informational",
    }
    targets = {"P1": "7 days", "P2": "14 days", "P3": "30 days", "P4": "90 days"}
    for p in PRIORITY_ORDER:
        _add_row(summary, [p, str(priorities.get(p, 0)), targets[p], meaning[p]], priority=p)

    if kev_items:
        doc.add_heading("Known Exploited Vulnerabilities", level=1)
        kev_table = _table(doc, ["Asset", "CVE", "Vulnerability", "KEV due date", "Owner"])
        for s in kev_items:
            _add_row(kev_table, [s.finding.asset_label, ", ".join(s.finding.cves) or "-", s.finding.name,
                                 s.kev_due_date or "-", s.owner])

    doc.add_heading("Top Findings", level=1)
    top = _table(doc, ["Priority", "Score", "Asset", "Vulnerability", "CVE", "CVSS", "EPSS", "Owner"])
    for s in scored[:15]:
        _add_row(top, [s.priority, f"{s.score:.1f}", s.finding.asset_label, s.finding.name,
                       ", ".join(s.finding.cves) or "-", f"{s.finding.cvss:.1f}", f"{s.epss:.3f}", s.owner],
                 priority=s.priority)

    doc.add_heading("Remediation Plan by Owner", level=1)
    for owner, items in group_by_owner(scored).items():
        counts = Counter(s.priority for s in items)
        summary_text = ", ".join(f"{p}: {counts[p]}" for p in PRIORITY_ORDER if counts.get(p))
        doc.add_heading(f"{owner} ({len(items)} findings; {summary_text})", level=2)
        owner_table = _table(doc, ["Priority", "Asset", "Criticality", "Vulnerability", "Recommended action", "Target"])
        for s in items:
            _add_row(owner_table, [s.priority, s.finding.asset_label, s.finding.asset_criticality or "unspecified",
                                   s.finding.name, s.finding.solution or "Review vendor guidance", f"{s.sla_days} days"],
                     priority=s.priority)

    doc.add_heading("Prioritization Methodology", level=1)
    for text in (
        "Base score = 60% x (CVSS / 10) + 40% x EPSS exploitation probability.",
        "The base score is scaled by asset criticality (critical 1.00, high 0.85, medium 0.65, low 0.45).",
        "CVEs listed in the CISA KEV catalog are raised to at least 85 points and gain 5 points.",
        "Known ransomware campaign use and internet exposure each add 5 points.",
        "P1: KEV listed or score >= 85. P2: 65 to 84.9. P3: 40 to 64.9. P4: below 40 or informational.",
    ):
        doc.add_paragraph(text, style="List Bullet")

    doc.save(str(path))
