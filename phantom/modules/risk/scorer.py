"""Explainable contextual risk scoring and prioritization engine."""

from dataclasses import asdict, dataclass
import ipaddress
import socket

from phantom.modules.fingerprint.banner import ServiceFingerprint
from phantom.modules.vulnintel.nvd_client import VulnerabilityMatch

EXPOSURE_WEIGHTS: dict[str, float] = {
    "internet": 1.0,
    "internal": 0.75,
    "localhost": 0.45,
}

CRITICALITY_WEIGHTS: dict[str, float] = {
    "critical": 1.15,
    "standard": 1.0,
    "low": 0.8,
}

CONFIDENCE_WEIGHTS: dict[str, float] = {
    "high": 1.0,
    "medium": 0.8,
    "low": 0.55,
}


@dataclass
class RiskAssessment:
    """Prioritized security finding with an explainable risk score."""

    host: str
    port: int
    service: str
    cve_id: str
    cvss_score: float
    risk_score: float
    priority: str
    explanation: str

    def to_dict(self) -> dict:
        return asdict(self)


def infer_exposure(host: str) -> str:
    """Classify network exposure from host IP/hostname."""
    try:
        resolved = socket.gethostbyname(host)
        ip_obj = ipaddress.ip_address(resolved)
    except (socket.gaierror, ValueError):
        return "internal"

    if ip_obj.is_loopback:
        return "localhost"
    if ip_obj.is_private:
        return "internal"
    return "internet"


def priority_label(score: float) -> str:
    """Map a 0.0-10.0 risk score to a triage priority bucket."""
    if score >= 8.5:
        return "CRITICAL"
    if score >= 6.5:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def score_finding(
    host: str,
    port: int,
    service: str,
    cve_id: str,
    cvss_score: float,
    confidence: str = "medium",
    asset_criticality: str = "standard",
    exposure: str | None = None,
) -> RiskAssessment:
    """Calculate a contextual, explainable risk score (0.0-10.0) for a finding."""
    resolved_exposure = exposure or infer_exposure(host)
    exp_w = EXPOSURE_WEIGHTS.get(resolved_exposure, 0.75)
    crit_w = CRITICALITY_WEIGHTS.get(asset_criticality, 1.0)
    conf_w = CONFIDENCE_WEIGHTS.get(confidence, 0.8)

    raw_score = max(0.0, cvss_score) * exp_w * crit_w * conf_w
    final_score = min(10.0, round(raw_score, 2))
    priority = priority_label(final_score)

    explanation = (
        f"CVSS {cvss_score} × exposure({resolved_exposure}={exp_w}) "
        f"× criticality({asset_criticality}={crit_w}) "
        f"× confidence({confidence}={conf_w}) = {final_score} [{priority}]"
    )
    return RiskAssessment(
        host=host,
        port=port,
        service=service,
        cve_id=cve_id,
        cvss_score=cvss_score,
        risk_score=final_score,
        priority=priority,
        explanation=explanation,
    )


def prioritize_assessment(
    services: list[ServiceFingerprint],
    vulnerabilities: dict[int, list[VulnerabilityMatch]],
    asset_criticality: str = "standard",
    exposure: str | None = None,
) -> list[RiskAssessment]:
    """Score and sort all vulnerability matches highest-risk first."""
    scored: list[RiskAssessment] = []
    for svc in services:
        for vuln in vulnerabilities.get(svc.port, []):
            scored.append(
                score_finding(
                    host=svc.host,
                    port=svc.port,
                    service=svc.service,
                    cve_id=vuln.cve_id,
                    cvss_score=vuln.cvss_score,
                    confidence=svc.confidence,
                    asset_criticality=asset_criticality,
                    exposure=exposure,
                )
            )
    return sorted(scored, key=lambda r: r.risk_score, reverse=True)
