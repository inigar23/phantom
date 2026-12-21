import { useEffect, useState } from "react";
import AttackMapGraph from "./components/AttackMapGraph.jsx";

const API_BASE = import.meta.env.VITE_API_URL || "http://127.0.0.1:8001";

const PORT_PRESETS = [
  { label: "Quick (8)", ports: "21,22,80,135,443,445,3306,8080" },
  { label: "Web (4)", ports: "80,443,8000,8080" },
  { label: "Windows/LAN (5)", ports: "135,139,445,3389,5985" },
];

const PRIORITY_BADGES = {
  CRITICAL: "bg-rose-600 text-white border-rose-900",
  HIGH: "bg-amber-400 text-purple-950 border-amber-700",
  MEDIUM: "bg-sky-400 text-purple-950 border-sky-700",
  LOW: "bg-emerald-400 text-purple-950 border-emerald-700",
};

function RetroWindow({ title, rightTag, children, className = "" }) {
  return (
    <div className={`win-window overflow-hidden ${className}`}>
      <div className="bg-gradient-to-r from-[#4c1d95] via-[#6d28d9] to-[#8b5cf6] px-3 py-1.5 flex items-center justify-between text-white">
        <div className="flex items-center gap-2">
          <span className="inline-block w-2.5 h-2.5 bg-pink-300 border border-white/70" />
          <span className="font-pixel text-xs font-bold tracking-wide">{title}</span>
        </div>
        <div className="flex items-center gap-1.5">
          {rightTag && (
            <span className="font-pixel text-[10px] bg-white/15 px-1.5 py-0.5 rounded">
              {rightTag}
            </span>
          )}
          <span className="win-btn text-purple-950 font-pixel text-[10px] w-4 h-4 flex items-center justify-center leading-none">
            _
          </span>
          <span className="win-btn text-purple-950 font-pixel text-[10px] w-4 h-4 flex items-center justify-center leading-none">
            ×
          </span>
        </div>
      </div>
      <div className="p-4 text-purple-950">{children}</div>
    </div>
  );
}

export default function App() {
  const [apiOnline, setApiOnline] = useState(false);
  const [target, setTarget] = useState("127.0.0.1");
  const [portsInput, setPortsInput] = useState(PORT_PRESETS[0].ports);
  const [criticality, setCriticality] = useState("standard");
  const [enableVulnintel, setEnableVulnintel] = useState(true);
  const [loading, setLoading] = useState(false);
  const [downloadingPdf, setDownloadingPdf] = useState(false);
  const [error, setError] = useState("");
  const [scanData, setScanData] = useState(null);
  const [selectedNode, setSelectedNode] = useState(null);

  useEffect(() => {
    fetch(`${API_BASE}/api/health`)
      .then((res) => setApiOnline(res.ok))
      .catch(() => setApiOnline(false));
  }, []);

  const parsePorts = () =>
    portsInput
      .split(",")
      .map((p) => Number(p.trim()))
      .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);

  const handleScan = async (e) => {
    e.preventDefault();
    setError("");
    setSelectedNode(null);
    const ports = parsePorts();
    if (ports.length === 0) {
      setError("Enter at least one valid port (1-65535).");
      return;
    }

    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target: target.trim(),
          ports,
          timeout: 0.5,
          asset_criticality: criticality,
          enable_vulnintel: enableVulnintel,
        }),
      });
      const body = await res.json();
      if (!res.ok) {
        setError(body.detail || "Scan blocked or failed.");
        setScanData(null);
      } else {
        setScanData(body);
      }
    } catch {
      setError(`Cannot reach PHANTOM API at ${API_BASE}.`);
    } finally {
      setLoading(false);
    }
  };

  const handleDownloadPdf = async () => {
    setError("");
    const ports = parsePorts();
    setDownloadingPdf(true);
    try {
      const res = await fetch(`${API_BASE}/api/report`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target: target.trim(),
          ports,
          timeout: 0.5,
          asset_criticality: criticality,
          enable_vulnintel: enableVulnintel,
        }),
      });
      if (!res.ok) {
        const body = await res.json();
        setError(body.detail || "PDF generation failed.");
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "phantom-dossier.pdf";
      link.click();
      URL.revokeObjectURL(url);
    } catch {
      setError("Could not download PDF dossier.");
    } finally {
      setDownloadingPdf(false);
    }
  };

  const primaryHost = scanData?.hosts?.[0];
  const assessment = primaryHost?.assessment;
  const attackMap = primaryHost?.attack_map;
  const openPortsCount = assessment?.recon?.open_ports?.length ?? 0;
  const servicesCount = assessment?.services?.length ?? 0;
  const risks = assessment?.prioritized_risks ?? [];
  const topPriority = risks[0]?.priority ?? "NONE";

  return (
    <div
      className="min-h-screen pb-16 text-white"
      style={{
        background:
          "radial-gradient(circle at 20% 15%, #a78bfa 0%, #7c3aed 42%, #4c1d95 100%)",
      }}
    >
      {/* Top Editorial Nav */}
      <header className="max-w-6xl mx-auto px-6 pt-6 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className="grid grid-cols-2 gap-1">
            <span className="w-2 h-2 rounded-full bg-white" />
            <span className="w-2 h-2 rounded-full bg-pink-200" />
            <span className="w-2 h-2 rounded-full bg-pink-200" />
            <span className="w-2 h-2 rounded-full bg-white" />
          </div>
          <span className="font-pixel text-xs tracking-[0.22em] font-bold">
            PHANTOM OS
          </span>
        </div>

        <div className="flex items-center gap-3">
          <span className="hidden sm:inline font-pixel text-[11px] text-purple-100/80">
            01 RECON · 02 FINGERPRINT · 03 VULNINTEL · 04 RISK · 05 MAP · 06 DOSSIER
          </span>
          <span
            className={`font-pixel text-xs px-3.5 py-1.5 rounded-full border backdrop-blur ${
              apiOnline
                ? "bg-white/15 border-white/40 text-white"
                : "bg-rose-950/60 border-rose-300/50 text-rose-200"
            }`}
          >
            {apiOnline ? "● PROTOCOL: ON" : "○ API OFFLINE"}
          </span>
        </div>
      </header>

      <main className="max-w-6xl mx-auto px-6 pt-8 space-y-6">
        {/* Editorial Hero + System Status Window */}
        <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
          <div className="lg:col-span-7 space-y-3">
            <p className="font-pixel text-xs tracking-widest text-purple-200">
              2026 // ATTACK SURFACE INTELLIGENCE
            </p>
            <h1 className="font-editorial text-5xl sm:text-6xl leading-[0.95] text-white">
              Security, <span className="italic text-pink-200">engineered.</span>
            </h1>
            <p className="text-sm sm:text-base text-purple-100/90 max-w-lg">
              Discover open ports, fingerprint services, correlate NIST CVEs, and
              map exposure paths—inside a scope-protected cybersecurity workstation.
            </p>
          </div>

          <div className="lg:col-span-5">
            <RetroWindow title="SYSTEM_STATUS.EXE" rightTag="v0.1.0">
              <div className="font-pixel text-xs space-y-1.5">
                <p>&gt; SCOPE GUARDRAIL : <span className="text-emerald-700 font-bold">ACTIVE</span></p>
                <p>&gt; NVD SQLITE CACHE: <span className="text-purple-700 font-bold">READY</span></p>
                <p>&gt; API CONNECTION  : <span className={apiOnline ? "text-emerald-700 font-bold" : "text-rose-600 font-bold"}>{apiOnline ? "ONLINE (:8001)" : "OFFLINE"}</span></p>
                <div className="pt-2">
                  <div className="win-inset p-1 flex gap-1">
                    {Array.from({ length: 12 }).map((_, i) => (
                      <div
                        key={i}
                        className={`h-3 flex-1 ${
                          apiOnline || i < 8 ? "bg-gradient-to-b from-pink-400 to-purple-600" : "bg-purple-200"
                        }`}
                      />
                    ))}
                  </div>
                </div>
              </div>
            </RetroWindow>
          </div>
        </section>

        {/* Scan Launcher Window */}
        <RetroWindow title="SCAN_LAUNCHER.EXE" rightTag="AUTHORIZED SCOPE ONLY">
          <form onSubmit={handleScan} className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
              <div className="md:col-span-3">
                <label className="block font-pixel text-[11px] font-bold mb-1">
                  TARGET (IP / CIDR)
                </label>
                <input
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  className="w-full win-inset px-3 py-2 text-sm font-pixel focus:outline-none"
                  placeholder="127.0.0.1"
                />
              </div>

              <div className="md:col-span-4">
                <label className="block font-pixel text-[11px] font-bold mb-1">
                  PORTS
                </label>
                <input
                  value={portsInput}
                  onChange={(e) => setPortsInput(e.target.value)}
                  className="w-full win-inset px-3 py-2 text-sm font-pixel focus:outline-none"
                />
              </div>

              <div className="md:col-span-2">
                <label className="block font-pixel text-[11px] font-bold mb-1">
                  CRITICALITY
                </label>
                <select
                  value={criticality}
                  onChange={(e) => setCriticality(e.target.value)}
                  className="w-full win-inset px-3 py-2 text-sm font-pixel"
                >
                  <option value="standard">Standard</option>
                  <option value="critical">Critical</option>
                  <option value="low">Low</option>
                </select>
              </div>

              <div className="md:col-span-3 flex gap-2">
                <button
                  type="submit"
                  disabled={loading}
                  className="flex-1 rounded-full bg-purple-950 hover:bg-purple-900 disabled:opacity-50 text-white font-pixel text-xs font-bold py-2.5 px-4 cursor-pointer shadow"
                >
                  {loading ? "SCANNING..." : "LAUNCH SCAN ↗"}
                </button>
                <button
                  type="button"
                  onClick={handleDownloadPdf}
                  disabled={downloadingPdf}
                  className="win-btn px-3 py-2 font-pixel text-xs font-bold cursor-pointer"
                >
                  {downloadingPdf ? "..." : "PDF"}
                </button>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-pixel text-[11px] text-purple-700">PRESETS:</span>
                {PORT_PRESETS.map((preset) => (
                  <button
                    key={preset.label}
                    type="button"
                    onClick={() => setPortsInput(preset.ports)}
                    className="win-btn px-2.5 py-1 font-pixel text-[11px] cursor-pointer hover:bg-pink-100"
                  >
                    {preset.label}
                  </button>
                ))}
              </div>

              <label className="flex items-center gap-2 font-pixel text-xs cursor-pointer">
                <input
                  type="checkbox"
                  checked={enableVulnintel}
                  onChange={(e) => setEnableVulnintel(e.target.checked)}
                  className="accent-purple-700"
                />
                Query NIST NVD (SQLite cached)
              </label>
            </div>
          </form>
        </RetroWindow>

        {error && (
          <RetroWindow title="ALERT.EXE" rightTag="BLOCKED">
            <p className="font-pixel text-xs text-rose-700 font-bold">
              [!] {error}
            </p>
          </RetroWindow>
        )}

        {assessment && (
          <>
            {/* 4 KPI Summary Cards */}
            <section className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <RetroWindow title="OPEN_PORTS">
                <p className="font-editorial text-4xl text-purple-900">{openPortsCount}</p>
              </RetroWindow>
              <RetroWindow title="SERVICES">
                <p className="font-editorial text-4xl text-indigo-700">{servicesCount}</p>
              </RetroWindow>
              <RetroWindow title="POTENTIAL_CVES">
                <p className="font-editorial text-4xl text-rose-600">{risks.length}</p>
              </RetroWindow>
              <RetroWindow title="TOP_PRIORITY">
                <p className="font-pixel text-xl font-bold text-purple-950 pt-1">{topPriority}</p>
              </RetroWindow>
            </section>

            {/* Attack Map + Node Inspector */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              <div className="lg:col-span-8">
                <RetroWindow
                  title="ATTACK_MAP.EXE"
                  rightTag={`${attackMap?.stats?.node_count ?? 0} NODES · ${attackMap?.stats?.edge_count ?? 0} EDGES`}
                >
                  <AttackMapGraph
                    graphData={attackMap}
                    onSelectNode={(node) => setSelectedNode(node)}
                  />
                </RetroWindow>
              </div>

              <div className="lg:col-span-4">
                <RetroWindow title="NODE_INSPECTOR.TXT" rightTag="CLICK GRAPH">
                  {selectedNode ? (
                    <div className="font-pixel text-xs space-y-2">
                      <p>
                        <span className="text-purple-600">TYPE:</span>{" "}
                        <span className="uppercase font-bold">{selectedNode.node_type}</span>
                      </p>
                      <p>
                        <span className="text-purple-600">LABEL:</span>{" "}
                        <span className="font-bold">{selectedNode.label}</span>
                      </p>
                      {selectedNode.confidence && (
                        <p>
                          <span className="text-purple-600">CONFIDENCE:</span>{" "}
                          {selectedNode.confidence}
                        </p>
                      )}
                      {selectedNode.risk_score !== undefined && (
                        <p>
                          <span className="text-purple-600">RISK SCORE:</span>{" "}
                          {selectedNode.risk_score}/10 ({selectedNode.priority})
                        </p>
                      )}
                      <p className="text-[10px] text-purple-500 break-all pt-2">
                        ID: {selectedNode.id}
                      </p>
                    </div>
                  ) : (
                    <p className="font-pixel text-xs text-purple-700/80">
                      Click any node inside ATTACK_MAP.EXE to inspect its metadata,
                      confidence, or risk score.
                    </p>
                  )}
                </RetroWindow>
              </div>
            </div>

            {/* Services + Prioritized Findings */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              <div className="lg:col-span-5">
                <RetroWindow title="SERVICES.LOG">
                  <div className="overflow-x-auto">
                    <table className="w-full text-xs text-left font-pixel">
                      <thead className="border-b-2 border-purple-200 text-purple-700">
                        <tr>
                          <th className="py-2">PORT</th>
                          <th className="py-2">SERVICE</th>
                          <th className="py-2">VER</th>
                          <th className="py-2">CONF</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-purple-200">
                        {assessment.services.map((svc) => (
                          <tr key={svc.port}>
                            <td className="py-2 font-bold">{svc.port}</td>
                            <td className="py-2">{svc.service}</td>
                            <td className="py-2">{svc.version || "—"}</td>
                            <td className="py-2 uppercase">{svc.confidence}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </RetroWindow>
              </div>

              <div className="lg:col-span-7">
                <RetroWindow title="RISK_TRIAGE.TXT">
                  {risks.length === 0 ? (
                    <p className="font-pixel text-xs text-purple-700">
                      No potential CVE matches recorded for the detected service versions.
                    </p>
                  ) : (
                    <div className="space-y-2.5">
                      {risks.map((risk) => (
                        <div
                          key={`${risk.port}-${risk.cve_id}`}
                          className="win-inset p-3 space-y-1"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-pixel text-xs font-bold">
                              {risk.cve_id} · {risk.service} (:{risk.port})
                            </span>
                            <span
                              className={`font-pixel text-[10px] font-bold px-2 py-0.5 border ${
                                PRIORITY_BADGES[risk.priority] || ""
                              }`}
                            >
                              {risk.priority} ({risk.risk_score}/10)
                            </span>
                          </div>
                          <p className="font-pixel text-[11px] text-purple-800">
                            {risk.explanation}
                          </p>
                        </div>
                      ))}
                    </div>
                  )}
                </RetroWindow>
              </div>
            </div>
          </>
        )}
      </main>

      {/* Retro Bottom Taskbar */}
      <footer className="fixed bottom-0 inset-x-0 bg-[#ede9fe] border-t-2 border-white text-purple-950 px-4 py-1.5 flex items-center justify-between text-xs font-pixel">
        <div className="flex items-center gap-2">
          <span className="win-btn px-2.5 py-0.5 font-bold">👻 Start</span>
          <span className="win-inset px-2.5 py-0.5 hidden sm:inline">
            C:\PHANTOM\DASHBOARD\
          </span>
        </div>
        <span>BUILT FOR WHAT&apos;S NEXT · 2026</span>
      </footer>
    </div>
  );
}
