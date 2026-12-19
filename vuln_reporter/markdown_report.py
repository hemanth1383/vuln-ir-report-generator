"""Markdown report renderer."""

from __future__ import annotations

from collections import Counter
from datetime import date

from .models import SEVERITY_ORDER
from .scoring import PRIORITY_ORDER, ScoredFinding, group_by_owner


def _cell(value) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _cves(item: ScoredFinding) -> str:
    return ", ".join(item.finding.cves) if item.finding.cves else "-"


def render_markdown(scored: list[ScoredFinding], report_date: date, title: str = "Vulnerability Remediation Report",
                    notes: list[str] | None = None) -> str:
    priorities = Counter(s.priority for s in scored)
    severities = Counter(s.finding.severity for s in scored)
    hosts = {s.finding.host for s in scored}
    kev_items = [s for s in scored if s.kev]

    lines = [
        f"# {title}",
        "",
        f"- Report date: {report_date.isoformat()}",
        f"- Findings: {len(scored)}",
        f"- Affected assets: {len(hosts)}",
        f"- Known exploited (CISA KEV): {len(kev_items)}",
        "",
        "## Executive Summary",
        "",
    ]
    p1 = priorities.get("P1", 0)
    lines.append(
        f"The scan identified {len(scored)} findings across {len(hosts)} assets. "
        f"{p1} finding(s) are rated P1 and should be remediated within 7 days, "
        f"including {len(kev_items)} finding(s) tied to vulnerabilities listed in the CISA Known Exploited "
        f"Vulnerabilities catalog."
    )
    lines += ["", "| Priority | Findings | Remediation target |", "| --- | --- | --- |"]
    targets = {"P1": "7 days", "P2": "14 days", "P3": "30 days", "P4": "90 days"}
    for p in PRIORITY_ORDER:
        lines.append(f"| {p} | {priorities.get(p, 0)} | {targets[p]} |")

    lines += ["", "| Scanner severity | Findings |", "| --- | --- |"]
    for sev in SEVERITY_ORDER:
        lines.append(f"| {sev.capitalize()} | {severities.get(sev, 0)} |")

    lines += ["", "## Prioritized Findings", "",
              "| Priority | Score | Asset | Vulnerability | CVE | CVSS | EPSS | KEV | Owner | Factors |",
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for s in scored:
        kev = "Yes (ransomware)" if s.ransomware else ("Yes" if s.kev else "No")
        lines.append("| " + " | ".join(_cell(v) for v in (
            s.priority, f"{s.score:.1f}", s.finding.asset_label, s.finding.name, _cves(s),
            f"{s.finding.cvss:.1f}", f"{s.epss:.3f}", kev, s.owner, "; ".join(s.reasons),
        )) + " |")

    if kev_items:
        lines += ["", "## Known Exploited Vulnerabilities", "",
                  "| Asset | CVE | Vulnerability | KEV due date | Owner |", "| --- | --- | --- | --- | --- |"]
        for s in kev_items:
            lines.append("| " + " | ".join(_cell(v) for v in (
                s.finding.asset_label, _cves(s), s.finding.name, s.kev_due_date or "-", s.owner)) + " |")

    lines += ["", "## Remediation by Owner", ""]
    for owner, items in group_by_owner(scored).items():
        counts = Counter(s.priority for s in items)
        summary = ", ".join(f"{p}: {counts[p]}" for p in PRIORITY_ORDER if counts.get(p))
        lines += [f"### {owner} ({len(items)} findings; {summary})", "",
                  "| Priority | Asset | Criticality | Vulnerability | Recommended action | Target |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for s in items:
            lines.append("| " + " | ".join(_cell(v) for v in (
                s.priority, s.finding.asset_label, s.finding.asset_criticality or "unspecified",
                s.finding.name, s.finding.solution or "Review vendor guidance", f"{s.sla_days} days")) + " |")
        lines.append("")

    lines += ["## Prioritization Methodology", "",
              "Each finding receives a score from 0 to 100:",
              "",
              "1. Base score = 60% x (CVSS / 10) + 40% x EPSS probability.",
              "2. The base score is scaled by asset criticality: critical 1.00, high 0.85, medium 0.65, low 0.45 (0.65 when unknown).",
              "3. Findings whose CVE is in the CISA KEV catalog are raised to at least 85 and gain 5 points.",
              "4. Known ransomware campaign use and internet exposure each add 5 points.",
              "",
              "Priority bands: P1 for KEV findings or scores of 85 and above, P2 for 65 to 84.9, P3 for 40 to 64.9, and P4 below 40. Informational scanner findings are always P4.",
              ""]
    if notes:
        lines += ["## Data Sources", ""] + [f"- {n}" for n in notes] + [""]
    return "\n".join(lines)
