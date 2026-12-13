import { useEffect, useState } from "react";

const API_BASE = "http://127.0.0.1:8000";

export default function App() {
  const [apiStatus, setApiStatus] = useState("checking...");

  useEffect(() => {
    fetch(`${API_BASE}/api/health`)
      .then((res) => res.json())
      .then((data) => setApiStatus(data.status === "ok" ? "Online" : "Error"))
      .catch(() => setApiStatus("Offline (start FastAPI on :8000)"));
  }, []);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-6">
      <div className="max-w-xl w-full rounded-2xl border border-slate-800 bg-slate-900/70 p-8 shadow-2xl">
        <div className="flex items-center justify-between mb-4">
          <h1 className="text-2xl font-bold tracking-tight text-cyan-400">
            PHANTOM
          </h1>
          <span className="text-xs font-mono px-3 py-1 rounded-full bg-slate-800 border border-slate-700">
            API: {apiStatus}
          </span>
        </div>
        <p className="text-slate-400 text-sm">
          Attack Surface Intelligence &amp; Vulnerability Assessment Platform
        </p>
      </div>
    </div>
  );
}
