"""Risk-based prioritization of vulnerability findings."""

from __future__ import annotations

from dataclasses import dataclass, field

from .intel import ThreatIntel
from .models import Finding

CRITICALITY_WEIGHT = {"critical": 1.0, "high": 0.85, "medium": 0.65, "low": 0.45}
DEFAULT_CRITICALITY = 0.65

SLA_DAYS = {"P1": 7, "P2": 14, "P3": 30, "P4": 90}


@dataclass
class ScoredFinding:
    finding: Finding
    score: float
    priority: str
    sla_days: int
    kev: bool
    ransomware: bool
    epss: float
    epss_percentile: float
    kev_due_date: str = ""
    reasons: list[str] = field(default_factory=list)

    @property
    def owner(self) -> str:
        return self.finding.owner or "Unassigned"


def _max_epss(finding: Finding, intel: ThreatIntel) -> tuple[float, float]:
    if not finding.cves:
        return 0.0, 0.0
    best = max(finding.cves, key=intel.epss_score)
    return intel.epss_score(best), intel.epss_percentile(best)


def score_finding(finding: Finding, intel: ThreatIntel) -> ScoredFinding:
    reasons: list[str] = []
    kev_entries = [intel.kev_entry(c) for c in finding.cves if intel.is_kev(c)]
    kev = bool(kev_entries)
    ransomware = any(e.known_ransomware for e in kev_entries if e)
    epss, percentile = _max_epss(finding, intel)
    criticality = CRITICALITY_WEIGHT.get(finding.asset_criticality, DEFAULT_CRITICALITY)

    # Base score: 60% technical severity (CVSS), 40% exploitation probability (EPSS).
    base = 0.6 * (finding.cvss / 10.0) + 0.4 * epss
    score = base * (0.7 + 0.3 * criticality) * 100
    reasons.append(f"CVSS {finding.cvss:.1f}")
    if epss:
        reasons.append(f"EPSS {epss:.3f}")

    if kev:
        # Confirmed exploitation in the wild outweighs the statistical score.
        score = max(score, 85.0) + 5.0
        reasons.append("Listed in CISA KEV")
    if ransomware:
        score += 5.0
        reasons.append("Known ransomware campaign use")
    if finding.internet_facing:
        score += 5.0
        reasons.append("Internet facing")
    if finding.asset_criticality:
        reasons.append(f"Asset criticality {finding.asset_criticality}")
    score = round(min(score, 100.0), 1)

    if finding.severity == "info":
        priority = "P4"
    elif kev or score >= 85:
        priority = "P1"
    elif score >= 65:
        priority = "P2"
    elif score >= 40:
        priority = "P3"
    else:
        priority = "P4"

    due = min((e.due_date for e in kev_entries if e and e.due_date), default="")
    return ScoredFinding(
        finding=finding,
        score=score,
        priority=priority,
        sla_days=SLA_DAYS[priority],
        kev=kev,
        ransomware=ransomware,
        epss=epss,
        epss_percentile=percentile,
        kev_due_date=due,
        reasons=reasons,
    )


PRIORITY_ORDER = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}


def score_all(findings: list[Finding], intel: ThreatIntel) -> list[ScoredFinding]:
    scored = [score_finding(f, intel) for f in findings]
    scored.sort(key=lambda s: (PRIORITY_ORDER[s.priority], -s.score, s.finding.host))
    return scored


def group_by_owner(scored: list[ScoredFinding]) -> dict[str, list[ScoredFinding]]:
    groups: dict[str, list[ScoredFinding]] = {}
    for item in scored:
        groups.setdefault(item.owner, []).append(item)
    return dict(sorted(groups.items(), key=lambda kv: (
        min(PRIORITY_ORDER[s.priority] for s in kv[1]), -max(s.score for s in kv[1]), kv[0]
    )))
