from phantom.core.pipeline import HostAssessment
from phantom.modules.attackmap.graph import (
    build_attack_graph,
    export_cytoscape_json,
)
from phantom.modules.fingerprint.banner import ServiceFingerprint
from phantom.modules.recon.prober import HostScanResult
from phantom.modules.risk.scorer import RiskAssessment
from phantom.modules.vulnintel.nvd_client import VulnerabilityMatch


def test_build_attack_graph_and_export_cytoscape():
    assessment = HostAssessment(
        recon=HostScanResult("192.168.1.10", [80], 1, 0.05, "2026-12-09T00:00:00Z"),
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
                explanation="CVSS 9.8...",
            )
        ],
    )

    graph = build_attack_graph(assessment)
    cyto = export_cytoscape_json(graph)

    assert cyto["stats"]["node_count"] == 4
    assert cyto["stats"]["edge_count"] == 3
    node_types = {n["data"]["node_type"] for n in cyto["nodes"]}
    assert node_types == {"host", "port", "service", "cve"}
    relations = {e["data"]["relation"] for e in cyto["edges"]}
    assert relations == {"exposes", "runs", "vulnerable_to"}
