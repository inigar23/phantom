"""End-to-end assessment pipeline chaining PHANTOM modules."""

from dataclasses import asdict, dataclass, field

from phantom.modules.fingerprint.banner import (
    ServiceFingerprint,
    fingerprint_open_ports,
)
from phantom.modules.recon.prober import HostScanResult, scan_host
from phantom.modules.risk.scorer import RiskAssessment, prioritize_assessment
from phantom.modules.vulnintel.cache import NVDCache
from phantom.modules.vulnintel.nvd_client import (
    VulnerabilityMatch,
    lookup_service_cves,
)


@dataclass
class HostAssessment:
    """Combined RECON + FINGERPRINT + VULNINTEL + RISK assessment for a host."""

    recon: HostScanResult
    services: list[ServiceFingerprint]
    vulnerabilities: dict[int, list[VulnerabilityMatch]] = field(default_factory=dict)
    prioritized_risks: list[RiskAssessment] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def assess_host(
    host: str,
    ports: list[int],
    timeout: float = 1.0,
    allow_public: bool = False,
    enable_vulnintel: bool = True,
    cache: NVDCache | None = None,
    asset_criticality: str = "standard",
) -> HostAssessment:
    """Run RECON -> FINGERPRINT -> VULNINTEL -> RISK ENGINE on an authorized host."""
    recon_result = scan_host(
        host=host,
        ports=ports,
        timeout=timeout,
        allow_public=allow_public,
    )
    services = fingerprint_open_ports(
        host=host,
        ports=recon_result.open_ports,
        timeout=timeout,
        allow_public=allow_public,
    )

    vulnerabilities: dict[int, list[VulnerabilityMatch]] = {}
    if enable_vulnintel:
        for svc in services:
            matches = lookup_service_cves(svc.service, svc.version, cache=cache)
            if matches:
                vulnerabilities[svc.port] = matches

    prioritized_risks = prioritize_assessment(
        services=services,
        vulnerabilities=vulnerabilities,
        asset_criticality=asset_criticality,
    )

    return HostAssessment(
        recon=recon_result,
        services=services,
        vulnerabilities=vulnerabilities,
        prioritized_risks=prioritized_risks,
    )
