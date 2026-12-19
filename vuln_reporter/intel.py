"""Threat intelligence sources: local CISA KEV catalog and EPSS scores, with optional live refresh."""

from __future__ import annotations

import csv
import json
import urllib.request
from dataclasses import dataclass
from pathlib import Path

KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_URL = "https://api.first.org/data/v1/epss"


@dataclass
class KevEntry:
    cve: str
    vendor: str
    product: str
    name: str
    date_added: str
    due_date: str
    ransomware_use: str

    @property
    def known_ransomware(self) -> bool:
        return self.ransomware_use.strip().lower() == "known"


@dataclass
class EpssScore:
    cve: str
    epss: float
    percentile: float


class ThreatIntel:
    def __init__(self, kev: dict[str, KevEntry] | None = None, epss: dict[str, EpssScore] | None = None):
        self.kev = kev or {}
        self.epss = epss or {}

    def is_kev(self, cve: str) -> bool:
        return cve.upper() in self.kev

    def kev_entry(self, cve: str) -> KevEntry | None:
        return self.kev.get(cve.upper())

    def epss_score(self, cve: str) -> float:
        score = self.epss.get(cve.upper())
        return score.epss if score else 0.0

    def epss_percentile(self, cve: str) -> float:
        score = self.epss.get(cve.upper())
        return score.percentile if score else 0.0


def parse_kev(data: dict) -> dict[str, KevEntry]:
    entries = {}
    for item in data.get("vulnerabilities", []):
        cve = str(item.get("cveID", "")).upper()
        if not cve:
            continue
        entries[cve] = KevEntry(
            cve=cve,
            vendor=str(item.get("vendorProject", "")),
            product=str(item.get("product", "")),
            name=str(item.get("vulnerabilityName", "")),
            date_added=str(item.get("dateAdded", "")),
            due_date=str(item.get("dueDate", "")),
            ransomware_use=str(item.get("knownRansomwareCampaignUse", "Unknown")),
        )
    return entries


def load_kev(path: Path) -> dict[str, KevEntry]:
    return parse_kev(json.loads(path.read_text(encoding="utf-8")))


def parse_epss_csv(text: str) -> dict[str, EpssScore]:
    lines = [line for line in text.splitlines() if line.strip() and not line.startswith("#")]
    scores = {}
    for row in csv.DictReader(lines):
        row = {str(k).strip().lower(): v for k, v in row.items()}
        cve = str(row.get("cve", "")).upper()
        if not cve:
            continue
        try:
            scores[cve] = EpssScore(cve, float(row.get("epss", 0)), float(row.get("percentile", 0)))
        except ValueError:
            continue
    return scores


def load_epss(path: Path) -> dict[str, EpssScore]:
    return parse_epss_csv(path.read_text(encoding="utf-8"))


def _fetch_json(url: str, timeout: float = 20.0) -> dict:
    request = urllib.request.Request(url, headers={"User-Agent": "vuln-reporter/1.0"})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - fixed https feeds
        return json.loads(response.read().decode("utf-8"))


def fetch_live_kev() -> dict[str, KevEntry]:
    return parse_kev(_fetch_json(KEV_FEED_URL))


def fetch_live_epss(cves: list[str], batch_size: int = 100) -> dict[str, EpssScore]:
    scores: dict[str, EpssScore] = {}
    unique = sorted({c.upper() for c in cves})
    for start in range(0, len(unique), batch_size):
        batch = unique[start:start + batch_size]
        data = _fetch_json(f"{EPSS_API_URL}?cve={','.join(batch)}")
        for item in data.get("data", []):
            cve = str(item.get("cve", "")).upper()
            scores[cve] = EpssScore(cve, float(item.get("epss", 0)), float(item.get("percentile", 0)))
    return scores


def load_intel(kev_path: Path | None, epss_path: Path | None, live: bool = False,
               cves: list[str] | None = None) -> tuple[ThreatIntel, list[str]]:
    """Load local intelligence, optionally refreshing from live feeds. Returns notes about fallbacks."""
    notes: list[str] = []
    kev = load_kev(kev_path) if kev_path else {}
    epss = load_epss(epss_path) if epss_path else {}
    if live:
        try:
            kev = fetch_live_kev()
            notes.append(f"KEV catalog refreshed from {KEV_FEED_URL}")
        except Exception as exc:  # network errors fall back to local data
            notes.append(f"Live KEV refresh failed ({exc}); using local KEV snapshot")
        try:
            live_epss = fetch_live_epss(cves or [])
            if live_epss:
                epss.update(live_epss)
                notes.append("EPSS scores refreshed from the FIRST EPSS API")
        except Exception as exc:
            notes.append(f"Live EPSS refresh failed ({exc}); using local EPSS snapshot")
    return ThreatIntel(kev, epss), notes
