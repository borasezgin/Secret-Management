import { useState } from "react";
import axios from "axios";

const steps = [
  "clone",
  "scan_gitleaks",
  "scan_trufflehog",
  "scan_checkov",
  "scan_kics",
  "normalize",
  "ai",
  "score",
  "policy"
];

const stepLabels = {
  clone: "Source code acquisition",
  scan_gitleaks: "Sensitive data detection",
  scan_trufflehog: "Credential verification",
  scan_checkov: "Infrastructure security",
  scan_kics: "Configuration compliance",
  normalize: "Data standardization",
  ai: "Intelligent risk assessment",
  score: "Risk quantification",
  policy: "Policy decision engine"
};

const riskColors = {
  critical: { bg: "#FCEBEB", color: "#A32D2D" },
  high:     { bg: "#FAEEDA", color: "#633806" },
  medium:   { bg: "#FAEEDA", color: "#854F0B" },
  low:      { bg: "#EAF3DE", color: "#27500A" }
};

const scoreRingColor = (score) => {
  if (score >= 75) return "#E24B4A";
  if (score >= 40) return "#EF9F27";
  return "#639922";
};

export default function App() {
  const [status, setStatus] = useState("idle");
  const [repo, setRepo] = useState("");
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [scanning, setScanning] = useState(false);

  const progress = status === "idle" || status === "done"
    ? (status === "done" ? 100 : 0)
    : Math.round(((steps.indexOf(status)) / steps.length) * 100);

    const downloadReport = () => {
      if (!repo) return;
      const name = repo.split("/").pop().replace(".git", "");
      window.open(`http://localhost:8000/report/${name}`, "_blank");
    };

    const startScan = async () => {

    if (!repo.trim()) return;
    const name = repo.split("/").pop().replace(".git", "");

    setScanning(true);
    setStatus("clone");
    setHistory(["clone"]);
    setResult(null);

    await axios.post(`http://localhost:8000/scan?repo_url=${repo}`);

    const interval = setInterval(async () => {
      try {
        const res = await axios.get(`http://localhost:8000/status/${name}`);
        const { step, history: backendHistory } = res.data;

        setHistory(backendHistory);
        setStatus(step);

        if (step === "done") {
          clearInterval(interval);
          setScanning(false);
          const final = await axios.get(`http://localhost:8000/latest/${name}`);
          setResult(final.data);
        }
      } catch {}
    }, 800);
  };

  const statusLabel =
    status === "idle" ? "Idle" :
    status === "done" ? "Complete" :
    `Running: ${stepLabels[status] ?? status}`;

  return (
    <div style={{
      minHeight: "100vh",
      backgroundColor: "#0b0f1a",
      color: "#e2e8f0",
      padding: "40px 32px",
      fontFamily: "'Inter', 'Segoe UI', sans-serif"
    }}>

      {/* HEADER */}
      <div style={{
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        flexWrap: "wrap",
        gap: 12,
        marginBottom: 32
      }}>

        {/* LEFT */}
        <div>
          <h1 style={{
            fontSize: 22,
            fontWeight: 600,
            color: "#f1f5f9",
            margin: 0
          }}>
            Security pipeline
          </h1>

          <p style={{
            fontSize: 13,
            color: "#64748b",
            marginTop: 4
          }}>
            Automated code risk analysis & decision engine
          </p>
        </div>

        {/* RIGHT */}
        <div style={{
          display: "flex",
          alignItems: "center",
          gap: 10
        }}>

          {/* STATUS */}
          <span style={{
            fontSize: 12,
            color: status === "done"
              ? "#4ade80"
              : status === "idle"
              ? "#64748b"
              : "#60a5fa",
            background: "#1e293b",
            padding: "5px 14px",
            borderRadius: 8,
            border: "0.5px solid #334155"
          }}>
            {statusLabel}
          </span>

          {/* BUTTON */}
          {status === "done" && (
            <button
              onClick={downloadReport}
              style={{
                padding: "6px 12px",
                borderRadius: 8,
                background: "#0d1f13",
                border: "1px solid #16a34a",
                cursor: "pointer",
                fontSize: 12,
                fontWeight: 600,
                color: "#fff",
                transition: "0.2s"
              }}
            >
              📄 Get Report
            </button>
          )}

        </div>
      </div>

      {/* INPUT */}
      <div style={{ display: "flex", gap: 10 }}>
        <input
          value={repo}
          onChange={(e) => setRepo(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && !scanning && startScan()}
          placeholder="https://github.com/org/repo.git"
          style={{
            flex: 1,
            padding: "12px 16px",
            borderRadius: 10,
            border: "0.5px solid #1e293b",
            background: "#111827",
            color: "#e2e8f0",
            fontSize: 13,
            outline: "none"
          }}
        />
        <button
          onClick={startScan}
          disabled={scanning}
          style={{
            padding: "12px 22px",
            borderRadius: 10,
            background: scanning ? "#1e293b" : "#1d4ed8",
            border: "none",
            cursor: scanning ? "not-allowed" : "pointer",
            fontWeight: 600,
            fontSize: 13,
            color: scanning ? "#475569" : "#fff",
            whiteSpace: "nowrap",
            transition: "background 0.2s"
          }}
        >
          {scanning ? "Scanning..." : "Scan repository"}
        </button>
      </div>

      {/* PROGRESS BAR */}
      <div style={{ height: 3, borderRadius: 2, background: "#1e293b", overflow: "hidden", marginTop: 10 }}>
        <div style={{
          height: "100%",
          width: `${progress}%`,
          borderRadius: 2,
          background: "#2563eb",
          transition: "width 0.4s ease"
        }} />
      </div>

      {/* PIPELINE GRID */}
      <div style={{
        display: "grid",
        gridTemplateColumns: "repeat(auto-fill, minmax(190px, 1fr))",
        gap: 10,
        marginTop: 24
      }}>
        {steps.map((step, i) => {
          const isActive = step === status;
          const isDone = history.includes(step) && !isActive;

          return (
            <div
              key={step}
              style={{
                padding: "14px 16px",
                borderRadius: 12,
                border: isActive
                  ? "1.5px solid #2563eb"
                  : isDone
                  ? "1.5px solid #16a34a"
                  : "0.5px solid #1e293b",
                background: isActive
                  ? "#0f1f3d"
                  : isDone
                  ? "#0d1f13"
                  : "#111827",
                transition: "all 0.25s"
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 5 }}>
                <span style={{
                  width: 7,
                  height: 7,
                  borderRadius: "50%",
                  background: isActive ? "#3b82f6" : isDone ? "#22c55e" : "#334155",
                  display: "inline-block",
                  flexShrink: 0
                }} />
                <span style={{ fontSize: 11, color: "#475569" }}>Step {i + 1}</span>
              </div>
              <div style={{
                fontSize: 13,
                fontWeight: 500,
                color: isActive ? "#93c5fd" : isDone ? "#86efac" : "#94a3b8"
              }}>
                {stepLabels[step]}
              </div>
            </div>
          );
        })}
      </div>

      {/* RESULTS */}
      {result && (
        
        <div style={{ marginTop: 48 }}>

          {/* METRICS */}
          <div style={{ display: "flex", alignItems: "center", gap: 16, flexWrap: "wrap", marginBottom: 24 }}>
            <div style={{
              width: 76,
              height: 76,
              borderRadius: "50%",
              border: `3px solid ${scoreRingColor(result.summary.score)}`,
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              justifyContent: "center",
              background: "#111827",
              flexShrink: 0
            }}>
              <span style={{ fontSize: 22, fontWeight: 600, color: "#f1f5f9" }}>{result.summary.score}</span>
              <span style={{ fontSize: 10, color: "#64748b", marginTop: 1 }}>/ 100</span>
            </div>

            <div style={{ display: "flex", gap: 10, flex: 1, flexWrap: "wrap" }}>
              {[
                { label: "Risk level", value: result.summary.risk },
                { label: "Policy decision", value: result.policy.decision },
                { label: "Findings", value: result.summary.top_findings?.length ?? 0 }
              ].map(({ label, value }) => (
                <div key={label} style={{
                  flex: 1,
                  minWidth: 120,
                  background: "#111827",
                  border: "0.5px solid #1e293b",
                  borderRadius: 10,
                  padding: "14px 16px"
                }}>
                  <div style={{ fontSize: 11, color: "#64748b", marginBottom: 4 }}>{label}</div>
                  <div style={{ fontSize: 20, fontWeight: 600, color: "#f1f5f9" }}>{value}</div>
                </div>
              ))}
            </div>
          </div>

          {/* FINDINGS */}
          <p style={{ fontSize: 13, fontWeight: 600, color: "#94a3b8", marginBottom: 10, letterSpacing: "0.04em", textTransform: "uppercase" }}>
            Top findings
          </p>

          {result.summary.top_findings.map((f, i) => (
            <div
              key={i}
              style={{
                background: "#111827",
                border: "0.5px solid #1e293b",
                borderRadius: 12,
                padding: "16px 18px",
                marginBottom: 10
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
                <code style={{ fontSize: 13, fontWeight: 600, color: "#e2e8f0", fontFamily: "'JetBrains Mono', monospace" }}>
                  <span style={{ color: "#64748b", fontSize: 11 }}>
                    <span style={{
                      fontSize: 10,
                      fontWeight: 600,
                      color: f.category === "SECRET" ? "#f87171" : "#a78bfa"
                    }}>
                      [{f.category}]
                    </span>
                  </span>{" "}
                  {f.rule.replace(/[-_]/g, " ")}
                  {f.count > 1 && (
                    <span style={{ marginLeft: 6, color: "#64748b", fontSize: 11 }}>
                      (x{f.count})
                    </span>
                  )}
                </code>
                <span style={{
                  fontSize: 11,
                  fontWeight: 600,
                  padding: "3px 10px",
                  borderRadius: 6,
                  background: riskColors[f.risk]?.bg ?? "#1e293b",
                  color: riskColors[f.risk]?.color ?? "#94a3b8"
                }}>
                  {f.risk.toUpperCase()}
                </span>
              </div>
              
              {f.attack_scenario && (
                <div style={{
                  fontSize: 11,
                  color: "#f59e0b",
                  marginBottom: 6
                }}>
                  → {f.attack_scenario}
                </div>
              )}

              <p style={{ fontSize: 12, color: "#94a3b8", lineHeight: 1.7, marginBottom: 8 }}>
                {f.why_risky?.slice(0, 160)}...
              </p>

              <div style={{
                borderTop: "0.5px solid #1e293b",
                paddingTop: 10,
                fontSize: 12,
                color: "#64748b",
                display: "flex",
                gap: 6
              }}>
                <span style={{ color: "#3b82f6", flexShrink: 0 }}>Fix:</span>
                <span style={{ color: "#94a3b8" }}>{f.fix}</span>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}