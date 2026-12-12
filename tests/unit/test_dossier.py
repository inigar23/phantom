from fastapi.testclient import TestClient

from phantom.api.app import app
from phantom.core.pipeline import HostAssessment
from phantom.modules.dossier.reporter import (
    build_markdown_report,
    build_pdf_report,
)
from phantom.modules.fingerprint.banner import ServiceFingerprint
from phantom.modules.recon.prober import HostScanResult
from phantom.modules.risk.scorer import RiskAssessment
from phantom.modules.vulnintel.nvd_client import VulnerabilityMatch

client = TestClient(app)


def _sample_assessment() -> HostAssessment:
    return HostAssessment(
        recon=HostScanResult("192.168.1.10", [80], 1, 0.05, "2026-12-12T00:00:00Z"),
        services=[ServiceFingerprint("192.168.1.10", 80, "Apache", "2.4.49", "high", "")],
        vulnerabilities={
            80: [VulnerabilityMatch("CVE-2021-41773", 9.8, "CRITICAL", "Path traversal")]
        },
        prioritized_risks=[
            RiskAssessment(
                host="192.168.1.10",
                port=80,
                service="Apache",
                cve_id="CVE-2021-41773",
                cvss_score=9.8,
                risk_score=8.45,
                priority="HIGH",
                explanation="CVSS 9.8 × exposure(internal=0.75) × criticality(critical=1.15) × confidence(high=1.0) = 8.45 [HIGH]",
            )
        ],
    )


def test_build_markdown_report_contains_sections():
    md = build_markdown_report(_sample_assessment())
    assert "PHANTOM Security Assessment Dossier: 192.168.1.10" in md
    assert "CVE-2021-41773" in md
    assert "potential" in md


def test_build_pdf_report_returns_valid_pdf_bytes():
    pdf_bytes = build_pdf_report(_sample_assessment())
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 500


def test_report_endpoint_returns_pdf_and_blocks_public():
    blocked = client.post("/api/report", json={"target": "8.8.8.8", "ports": [80]})
    assert blocked.status_code == 403

    ok = client.post(
        "/api/report",
        json={"target": "127.0.0.1", "ports": [59995], "enable_vulnintel": False},
    )
    assert ok.status_code == 200
    assert ok.headers["content-type"] == "application/pdf"
    assert ok.content.startswith(b"%PDF-")
