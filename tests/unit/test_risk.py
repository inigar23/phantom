from phantom.modules.fingerprint.banner import ServiceFingerprint
from phantom.modules.risk.scorer import (
    infer_exposure,
    prioritize_assessment,
    score_finding,
)
from phantom.modules.vulnintel.nvd_client import VulnerabilityMatch


def test_infer_exposure_classifies_hosts():
    assert infer_exposure("127.0.0.1") == "localhost"
    assert infer_exposure("192.168.1.50") == "internal"
    assert infer_exposure("8.8.8.8") == "internet"


def test_score_finding_prod_internet_vs_local_low_confidence():
    prod = score_finding(
        host="8.8.8.8",
        port=443,
        service="Apache",
        cve_id="CVE-2021-41773",
        cvss_score=9.8,
        confidence="high",
        asset_criticality="critical",
        exposure="internet",
    )
    local = score_finding(
        host="127.0.0.1",
        port=8080,
        service="Apache",
        cve_id="CVE-2021-41773",
        cvss_score=9.8,
        confidence="low",
        asset_criticality="low",
        exposure="localhost",
    )
    assert prod.risk_score == 10.0
    assert prod.priority == "CRITICAL"
    assert local.risk_score == 1.94
    assert local.priority == "LOW"
    assert "CVSS 9.8" in prod.explanation


def test_prioritize_assessment_sorts_highest_risk_first():
    services = [
        ServiceFingerprint("192.168.1.10", 22, "OpenSSH", "8.9p1", "high", ""),
        ServiceFingerprint("192.168.1.10", 80, "Apache", "2.4.49", "high", ""),
    ]
    vulns = {
        22: [VulnerabilityMatch("CVE-2023-0001", 5.0, "MEDIUM", "Medium bug")],
        80: [VulnerabilityMatch("CVE-2021-41773", 9.8, "CRITICAL", "Critical bug")],
    }
    ranked = prioritize_assessment(services, vulns, asset_criticality="standard")
    assert len(ranked) == 2
    assert ranked[0].cve_id == "CVE-2021-41773"
    assert ranked[0].risk_score > ranked[1].risk_score
