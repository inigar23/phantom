import { useEffect, useState } from "react";
import AttackMapGraph from "./components/AttackMapGraph.jsx";

const API_BASE = import.meta.env.VITE_API_URL || "http://127.0.0.1:8001";

const PRIORITY_STYLES = {
  CRITICAL: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  HIGH: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  MEDIUM: "bg-sky-500/20 text-sky-300 border-sky-500/40",
  LOW: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40",
};

export default function App() {
  const [apiOnline, setApiOnline] = useState(false);
  const [target, setTarget] = useState("127.0.0.1");
  const [portsInput, setPortsInput] = useState("21,22,80,135,443,445,3306,8080");
  const [criticality, setCriticality] = useState("standard");
  const [enableVulnintel, setEnableVulnintel] = useState(true);
  const [loading, setLoading] = useState(false);
  const [downloadingPdf, setDownloadingPdf] = useState(false);
  const [error, setError] = useState("");
  const [scanData, setScanData] = useState(null);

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
        setError(body.detail || "Scan failed.");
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
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/60 backdrop-blur">
        <div className="max-w-6xl mx-auto px-6 py-4 flex items-center justify-between">
          <div>
            <h1 className="text-xl font-bold tracking-wider text-cyan-400">
              PHANTOM
            </h1>
            <p className="text-xs text-slate-400">
              Attack Surface Intelligence &amp; Vulnerability Assessment
            </p>
          </div>
          <span
            className={`text-xs font-mono px-3 py-1 rounded-full border ${
              apiOnline
                ? "bg-emerald-500/10 text-emerald-300 border-emerald-500/30"
                : "bg-rose-500/10 text-rose-300 border-rose-500/30"
            }`}
          >
            {apiOnline ? "API: Online" : "API: Offline"}
          </span>
        </div>
      </header>

      <main className="max-w-6xl mx-auto px-6 py-8 space-y-6">
        <form
          onSubmit={handleScan}
          className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6 grid grid-cols-1 md:grid-cols-12 gap-4 items-end"
        >
          <div className="md:col-span-3">
            <label className="block text-xs text-slate-400 mb-1">
              Authorized Target (IP / CIDR)
            </label>
            <input
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm font-mono focus:outline-none focus:border-cyan-400"
              placeholder="127.0.0.1"
            />
          </div>

          <div className="md:col-span-4">
            <label className="block text-xs text-slate-400 mb-1">
              Ports (comma-separated)
            </label>
            <input
              value={portsInput}
              onChange={(e) => setPortsInput(e.target.value)}
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm font-mono focus:outline-none focus:border-cyan-400"
            />
          </div>

          <div className="md:col-span-2">
            <label className="block text-xs text-slate-400 mb-1">
              Asset Criticality
            </label>
            <select
              value={criticality}
              onChange={(e) => setCriticality(e.target.value)}
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm"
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
              className="flex-1 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold text-sm py-2 px-4 cursor-pointer"
            >
              {loading ? "Scanning..." : "Launch Scan"}
            </button>
            <button
              type="button"
              onClick={handleDownloadPdf}
              disabled={downloadingPdf}
              className="rounded-lg border border-slate-700 hover:border-cyan-400 text-slate-200 text-sm py-2 px-3 cursor-pointer"
            >
              {downloadingPdf ? "..." : "PDF"}
            </button>
          </div>

          <label className="md:col-span-12 flex items-center gap-2 text-xs text-slate-400">
            <input
              type="checkbox"
              checked={enableVulnintel}
              onChange={(e) => setEnableVulnintel(e.target.checked)}
              className="accent-cyan-400"
            />
            Query NIST NVD for potential CVEs (cached in SQLite)
          </label>
        </form>

        {error && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
            {error}
          </div>
        )}

        {assessment && (
          <>
            <section className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <p className="text-xs text-slate-400">Open Ports</p>
                <p className="text-2xl font-bold text-cyan-400 mt-1">{openPortsCount}</p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <p className="text-xs text-slate-400">Services</p>
                <p className="text-2xl font-bold text-indigo-400 mt-1">{servicesCount}</p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <p className="text-xs text-slate-400">Potential CVEs</p>
                <p className="text-2xl font-bold text-rose-400 mt-1">{risks.length}</p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <p className="text-xs text-slate-400">Top Priority</p>
                <p className="text-2xl font-bold text-amber-300 mt-1">{topPriority}</p>
              </div>
            </section>

            <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-200">
                  Attack Surface Map ({attackMap?.stats?.node_count ?? 0} nodes,{" "}
                  {attackMap?.stats?.edge_count ?? 0} edges)
                </h2>
                <span className="text-xs text-slate-400">
                  Host ➔ Port ➔ Service ➔ CVE
                </span>
              </div>
              <AttackMapGraph graphData={attackMap} />
            </section>

            <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6 space-y-3">
              <h2 className="text-sm font-semibold text-slate-200">
                Discovered Services
              </h2>
              <div className="overflow-x-auto">
                <table className="w-full text-sm text-left">
                  <thead className="text-xs text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2">Port</th>
                      <th className="py-2">Service</th>
                      <th className="py-2">Version</th>
                      <th className="py-2">Confidence</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {assessment.services.map((svc) => (
                      <tr key={svc.port}>
                        <td className="py-2 font-mono text-cyan-300">{svc.port}</td>
                        <td className="py-2">{svc.service}</td>
                        <td className="py-2 font-mono text-slate-300">
                          {svc.version || "—"}
                        </td>
                        <td className="py-2 uppercase text-xs font-mono">
                          {svc.confidence}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6 space-y-3">
              <h2 className="text-sm font-semibold text-slate-200">
                Prioritized Findings (RISK ENGINE)
              </h2>
              {risks.length === 0 ? (
                <p className="text-sm text-slate-400">
                  No potential CVE matches found for the discovered service versions.
                </p>
              ) : (
                <div className="space-y-3">
                  {risks.map((risk) => (
                    <div
                      key={`${risk.port}-${risk.cve_id}`}
                      className="rounded-xl border border-slate-800 bg-slate-950/70 p-4 flex flex-col gap-1"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono font-semibold text-rose-300">
                          {risk.cve_id} · {risk.service} (Port {risk.port})
                        </span>
                        <span
                          className={`text-xs font-mono px-2.5 py-0.5 rounded-full border ${
                            PRIORITY_STYLES[risk.priority] || ""
                          }`}
                        >
                          {risk.priority} ({risk.risk_score}/10)
                        </span>
                      </div>
                      <p className="text-xs text-slate-400 font-mono">
                        {risk.explanation}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </>
        )}
      </main>
    </div>
  );
}
