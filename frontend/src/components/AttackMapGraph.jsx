import { useEffect, useRef } from "react";
import cytoscape from "cytoscape";

export default function AttackMapGraph({ graphData, onSelectNode }) {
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
            color: "#2e1065",
            "font-family": "JetBrains Mono, monospace",
            "font-size": "11px",
            "font-weight": 600,
            "text-valign": "bottom",
            "text-margin-y": 6,
            "background-color": "#7c3aed",
            width: 34,
            height: 34,
            "border-width": 2,
            "border-color": "#ffffff",
          },
        },
        {
          selector: 'node[node_type = "host"]',
          style: { "background-color": "#4c1d95", shape: "hexagon", width: 42, height: 42 },
        },
        {
          selector: 'node[node_type = "port"]',
          style: { "background-color": "#6366f1", shape: "round-rectangle" },
        },
        {
          selector: 'node[node_type = "service"]',
          style: { "background-color": "#0284c7", shape: "ellipse" },
        },
        {
          selector: 'node[node_type = "cve"]',
          style: { "background-color": "#e11d48", shape: "diamond", width: 38, height: 38 },
        },
        {
          selector: "node:selected",
          style: {
            "border-width": 4,
            "border-color": "#f472b6",
          },
        },
        {
          selector: "edge",
          style: {
            width: 2,
            "line-color": "#a78bfa",
            "target-arrow-color": "#5b21b6",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            label: "data(relation)",
            "font-size": "9px",
            color: "#4c1d95",
            "text-rotation": "autorotate",
          },
        },
      ],
    });

    cy.on("tap", "node", (evt) => {
      if (onSelectNode) {
        onSelectNode(evt.target.data());
      }
    });

    return () => cy.destroy();
  }, [graphData, onSelectNode]);

  return (
    <div
      ref={containerRef}
      className="w-full h-80 win-inset"
      style={{
        backgroundImage:
          "radial-gradient(#ddd6fe 1px, transparent 1px)",
        backgroundSize: "16px 16px",
      }}
    />
  );
}
