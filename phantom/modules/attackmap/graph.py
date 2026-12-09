"""Build NetworkX attack surface graphs and export Cytoscape.js JSON."""

import networkx as nx

from phantom.core.pipeline import HostAssessment


def build_attack_graph(assessment: HostAssessment) -> nx.DiGraph:
    """Construct a directed attack graph (Host -> Port -> Service -> CVE)."""
    graph = nx.DiGraph()
    host = assessment.recon.host
    host_id = f"host:{host}"
    graph.add_node(host_id, label=host, node_type="host")

    service_node_by_port: dict[int, str] = {}
    for svc in assessment.services:
        port_id = f"port:{host}:{svc.port}"
        graph.add_node(port_id, label=f"Port {svc.port}", node_type="port", port=svc.port)
        graph.add_edge(host_id, port_id, relation="exposes")

        svc_label = f"{svc.service} {svc.version}".strip()
        svc_id = f"svc:{host}:{svc.port}:{svc.service}"
        graph.add_node(
            svc_id,
            label=svc_label,
            node_type="service",
            confidence=svc.confidence,
        )
        graph.add_edge(port_id, svc_id, relation="runs")
        service_node_by_port[svc.port] = svc_id

    for risk in assessment.prioritized_risks:
        svc_id = service_node_by_port.get(risk.port)
        if not svc_id:
            continue
        cve_id = f"cve:{host}:{risk.port}:{risk.cve_id}"
        graph.add_node(
            cve_id,
            label=risk.cve_id,
            node_type="cve",
            risk_score=risk.risk_score,
            priority=risk.priority,
        )
        graph.add_edge(svc_id, cve_id, relation="vulnerable_to")

    return graph


def export_cytoscape_json(graph: nx.DiGraph) -> dict:
    """Export a NetworkX DiGraph into Cytoscape.js-compatible nodes & edges JSON."""
    nodes = [
        {"data": {"id": node_id, **attrs}}
        for node_id, attrs in graph.nodes(data=True)
    ]
    edges = [
        {"data": {"id": f"{src}->{dst}", "source": src, "target": dst, **attrs}}
        for src, dst, attrs in graph.edges(data=True)
    ]
    return {
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "node_count": graph.number_of_nodes(),
            "edge_count": graph.number_of_edges(),
        },
    }
