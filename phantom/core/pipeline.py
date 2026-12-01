"""End-to-end assessment pipeline chaining PHANTOM modules."""

from dataclasses import asdict, dataclass

from phantom.modules.fingerprint.banner import (
    ServiceFingerprint,
    fingerprint_open_ports,
)
from phantom.modules.recon.prober import HostScanResult, scan_host


@dataclass
class HostAssessment:
    """Combined RECON + FINGERPRINT assessment for a single authorized host."""

    recon: HostScanResult
    services: list[ServiceFingerprint]

    def to_dict(self) -> dict:
        return asdict(self)


def assess_host(
    host: str,
    ports: list[int],
    timeout: float = 1.0,
    allow_public: bool = False,
) -> HostAssessment:
    """Run RECON port discovery followed by FINGERPRINT service identification."""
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
    return HostAssessment(recon=recon_result, services=services)
