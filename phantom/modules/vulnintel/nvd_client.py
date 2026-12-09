"""NIST National Vulnerability Database (NVD) REST API v2.0 client."""

from dataclasses import asdict, dataclass
import json
from typing import TYPE_CHECKING
import urllib.error
import urllib.parse
import urllib.request

if TYPE_CHECKING:
    from phantom.modules.vulnintel.cache import NVDCache

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


@dataclass
class VulnerabilityMatch:
    """A potential CVE match returned by vulnerability intelligence lookup."""

    cve_id: str
    cvss_score: float
    severity: str
    description: str
    status: str = "potential"

    def to_dict(self) -> dict:
        return asdict(self)


def _extract_cvss(cve_item: dict) -> tuple[float, str]:
    """Extract (base_score, severity) from NVD metrics, supporting v3.1, v3.0, and v2."""
    metrics = cve_item.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key)
        if entries:
            data = entries[0].get("cvssData", {})
            score = float(data.get("baseScore", 0.0))
            severity = str(data.get("baseSeverity", "UNKNOWN")).upper()
            return (score, severity)

    v2_entries = metrics.get("cvssMetricV2")
    if v2_entries:
        data = v2_entries[0].get("cvssData", {})
        score = float(data.get("baseScore", 0.0))
        severity = str(v2_entries[0].get("baseSeverity", "UNKNOWN")).upper()
        return (score, severity)

    return (0.0, "UNKNOWN")


def _extract_english_description(cve_item: dict) -> str:
    """Return the English CVE description if present."""
    for desc in cve_item.get("descriptions", []):
        if desc.get("lang") == "en":
            return str(desc.get("value", "")).strip()
    descriptions = cve_item.get("descriptions", [])
    return str(descriptions[0].get("value", "")).strip() if descriptions else ""


def parse_nvd_response(payload: dict) -> list[VulnerabilityMatch]:
    """Parse raw NVD API v2.0 JSON payload into VulnerabilityMatch objects."""
    matches: list[VulnerabilityMatch] = []
    for entry in payload.get("vulnerabilities", []):
        cve = entry.get("cve", {})
        cve_id = cve.get("id", "")
        if not cve_id:
            continue
        score, severity = _extract_cvss(cve)
        description = _extract_english_description(cve)
        matches.append(
            VulnerabilityMatch(
                cve_id=cve_id,
                cvss_score=score,
                severity=severity,
                description=description,
                status="potential",
            )
        )
    return matches


def search_cves(
    keyword: str,
    max_results: int = 5,
    timeout: float = 10.0,
    cache: "NVDCache | None" = None,
) -> list[VulnerabilityMatch]:
    """Query the NIST NVD API (or local cache) for potential CVEs matching a keyword."""
    cleaned = keyword.strip()
    if not cleaned:
        return []

    if cache is not None:
        cached = cache.get(cleaned)
        if cached is not None:
            return cached

    encoded = urllib.parse.quote_plus(cleaned)
    url = f"{NVD_API_URL}?keywordSearch={encoded}&resultsPerPage={max_results}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "PHANTOM-Security-Scanner/0.1"},
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        matches = parse_nvd_response(payload)
        if cache is not None:
            cache.set(cleaned, matches)
        return matches
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError):
        return []


def lookup_service_cves(
    service: str,
    version: str,
    max_results: int = 5,
    timeout: float = 10.0,
    cache: "NVDCache | None" = None,
) -> list[VulnerabilityMatch]:
    """Look up potential CVEs for a fingerprinted service only when a version is known."""
    if not service.strip() or not version.strip():
        return []
    return search_cves(
        f"{service.strip()} {version.strip()}",
        max_results=max_results,
        timeout=timeout,
        cache=cache,
    )
