"""Scan finding model and parsers for Nessus-style and Qualys-style exports."""

from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

SEVERITY_BY_NUMBER = {"0": "info", "1": "low", "2": "medium", "3": "high", "4": "critical", "5": "critical"}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


class InputError(ValueError):
    """Raised when a scan export cannot be read."""


@dataclass
class Finding:
    host: str
    hostname: str
    plugin_id: str
    name: str
    severity: str
    cvss: float
    cves: list[str] = field(default_factory=list)
    solution: str = ""
    port: str = ""
    owner: str = ""
    asset_criticality: str = ""
    internet_facing: bool = False
    source: str = ""

    @property
    def asset_label(self) -> str:
        return f"{self.hostname} ({self.host})" if self.hostname and self.hostname != self.host else self.host


def normalize_severity(value: str, cvss: float | None = None) -> str:
    text = str(value or "").strip().lower()
    if text in SEVERITY_ORDER:
        return text
    if text in SEVERITY_BY_NUMBER:
        return SEVERITY_BY_NUMBER[text]
    if text in {"informational", "none"}:
        return "info"
    if cvss is not None:
        if cvss >= 9.0:
            return "critical"
        if cvss >= 7.0:
            return "high"
        if cvss >= 4.0:
            return "medium"
        if cvss > 0:
            return "low"
    return "info"


def _float(value) -> float:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return 0.0


def _bool(value) -> bool:
    return str(value or "").strip().lower() in {"true", "yes", "y", "1"}


def extract_cves(*values) -> list[str]:
    found: list[str] = []
    for value in values:
        if value is None:
            continue
        items = value if isinstance(value, list) else [value]
        for item in items:
            for cve in CVE_RE.findall(str(item)):
                cve = cve.upper()
                if cve not in found:
                    found.append(cve)
    return found


def _lower_keys(record: dict) -> dict:
    return {str(k).strip().lower().replace(" ", "_"): v for k, v in record.items()}


def _get(record: dict, *names: str) -> str:
    for name in names:
        if name in record and record[name] not in (None, ""):
            return str(record[name]).strip()
    return ""


def detect_format(records: list[dict]) -> str:
    if not records:
        return "generic"
    keys = set(_lower_keys(records[0]))
    if {"plugin_id", "plugin_name"} & keys and "host" in keys or "plugin_id" in keys:
        return "nessus"
    if "qid" in keys or "title" in keys and "ip" in keys:
        return "qualys"
    return "generic"


def parse_record(raw: dict, fmt: str) -> Finding | None:
    r = _lower_keys(raw)
    if fmt == "nessus":
        host = _get(r, "host", "ip_address")
        cvss = _float(_get(r, "cvss_v3_base_score", "cvss_v3.0_base_score", "cvss_v4_base_score", "cvss_v4.0_base_score",
                          "cvss_v2_base_score", "cvss_v2.0_base_score", "cvss"))
        finding = Finding(
            host=host,
            hostname=_get(r, "dns_name", "hostname", "fqdn") or host,
            plugin_id=_get(r, "plugin_id", "plugin"),
            name=_get(r, "name", "plugin_name"),
            severity=normalize_severity(_get(r, "risk", "severity"), cvss),
            cvss=cvss,
            cves=extract_cves(r.get("cve")),
            solution=_get(r, "solution"),
            port=_get(r, "port"),
            source="nessus",
        )
    elif fmt == "qualys":
        host = _get(r, "ip", "host", "ip_address")
        cvss = _float(_get(r, "cvss3_base", "cvss_base", "cvss"))
        finding = Finding(
            host=host,
            hostname=_get(r, "dns", "dns_name", "hostname", "netbios") or host,
            plugin_id=_get(r, "qid"),
            name=_get(r, "title", "name"),
            severity=normalize_severity(_get(r, "severity"), cvss),
            cvss=cvss,
            cves=extract_cves(r.get("cve_id"), r.get("cve")),
            solution=_get(r, "solution"),
            port=_get(r, "port"),
            source="qualys",
        )
    else:
        host = _get(r, "host", "ip", "ip_address", "asset")
        cvss = _float(_get(r, "cvss", "cvss_score", "cvss3_base"))
        finding = Finding(
            host=host,
            hostname=_get(r, "hostname", "dns_name") or host,
            plugin_id=_get(r, "plugin_id", "qid", "id"),
            name=_get(r, "name", "title", "vulnerability"),
            severity=normalize_severity(_get(r, "severity", "risk"), cvss),
            cvss=cvss,
            cves=extract_cves(r.get("cve"), r.get("cves"), r.get("cve_id")),
            solution=_get(r, "solution", "remediation"),
            port=_get(r, "port"),
            source="generic",
        )
    finding.owner = _get(r, "owner", "asset_owner", "team")
    finding.asset_criticality = _get(r, "asset_criticality", "criticality").lower()
    finding.internet_facing = _bool(_get(r, "internet_facing", "external"))
    if not finding.host and not finding.name:
        return None
    return finding


def load_scan(path: Path, fmt: str = "auto") -> list[Finding]:
    if not path.is_file():
        raise InputError(f"scan file not found: {path}")
    suffix = path.suffix.lower()
    if suffix == ".csv":
        with path.open(newline="", encoding="utf-8-sig") as fh:
            records = [dict(row) for row in csv.DictReader(fh)]
    elif suffix == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            for key in ("findings", "results", "records", "vulnerabilities", "data"):
                if key in data:
                    data = data[key]
                    break
        if not isinstance(data, list):
            raise InputError(f"{path} must contain a JSON array of findings")
        records = [dict(r) for r in data]
    else:
        raise InputError(f"unsupported scan format '{suffix}'; use .csv or .json")

    if fmt == "auto":
        fmt = detect_format(records)
    findings = []
    for record in records:
        finding = parse_record(record, fmt)
        if finding is not None:
            findings.append(finding)
    return findings
