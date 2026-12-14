import { useEffect, useRef } from "react";
import cytoscape from "cytoscape";

export default function AttackMapGraph({ graphData }) {
  const containerRef = useRef(null);

  useEffect(() => {
    if (!containerRef.current || !graphData) return;

    const elements = [
      ...(graphData.nodes || []),
      ...(graphData.edges || []),
    ];

    const cy = cytoscape({
      container: containerRef.current,
      elements,
      layout: {
        name: "breadthfirst",
        directed: true,
        padding: 24,
        spacingFactor: 1.35,
      },
      style: [
        {
          selector: "node",
          style: {
            label: "data(label)",
            color: "#f8fafc",
            "font-size": "11px",
            "text-valign": "bottom",
            "text-margin-y": 6,
            "background-color": "#6366f1",
            width: 34,
            height: 34,
            "border-width": 2,
            "border-color": "#1e293b",
          },
        },
        {
          selector: 'node[node_type = "host"]',
          style: { "background-color": "#06b6d4", shape: "hexagon", width: 42, height: 42 },
        },
        {
          selector: 'node[node_type = "port"]',
          style: { "background-color": "#6366f1", shape: "round-rectangle" },
        },
        {
          selector: 'node[node_type = "service"]',
          style: { "background-color": "#a855f7", shape: "ellipse" },
        },
        {
          selector: 'node[node_type = "cve"]',
          style: { "background-color": "#f43f5e", shape: "diamond", width: 38, height: 38 },
        },
        {
          selector: "edge",
          style: {
            width: 2,
            "line-color": "#475569",
            "target-arrow-color": "#38bdf8",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            label: "data(relation)",
            "font-size": "9px",
            color: "#94a3b8",
            "text-rotation": "autorotate",
          },
        },
      ],
    });

    return () => cy.destroy();
  }, [graphData]);

  return (
    <div
      ref={containerRef}
      className="w-full h-80 rounded-xl bg-slate-950 border border-slate-800"
    />
  );
}
