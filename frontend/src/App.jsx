import { useState, useRef } from "react";
import axios from "axios";

const API = "http://localhost:8080";

// ── Risk gauge ────────────────────────────────────────
function RiskGauge({ score }) {
  const color = score >= 70 ? "#E24B4A" : score >= 40 ? "#F59E0B" : "#10B981";
  const label = score >= 70 ? "HIGH RISK" : score >= 40 ? "MEDIUM RISK" : "LOW RISK";
  const r = 54, cx = 64, cy = 64;
  const circ = 2 * Math.PI * r;
  const dash = (score / 100) * circ * 0.75;
  const gap  = circ - dash;

  return (
    <div style={{ textAlign: "center" }}>
      <svg width="128" height="96" viewBox="0 0 128 96">
        <circle cx={cx} cy={cy} r={r} fill="none" stroke="#1e293b"
          strokeWidth="10" strokeDasharray={`${circ * 0.75} ${circ * 0.25}`}
          strokeLinecap="round" transform={`rotate(135 ${cx} ${cy})`} />
        <circle cx={cx} cy={cy} r={r} fill="none" stroke={color}
          strokeWidth="10" strokeDasharray={`${dash} ${gap + circ * 0.25}`}
          strokeLinecap="round" transform={`rotate(135 ${cx} ${cy})`}
          style={{ transition: "stroke-dasharray 1s ease" }} />
        <text x={cx} y={cy - 4} textAnchor="middle"
          fill={color} fontSize="22" fontWeight="700" fontFamily="monospace">
          {score}
        </text>
        <text x={cx} y={cy + 14} textAnchor="middle"
          fill="#94a3b8" fontSize="8" fontFamily="monospace">
          / 100
        </text>
      </svg>
      <div style={{ color, fontSize: "11px", fontWeight: "700",
        letterSpacing: "2px", fontFamily: "monospace", marginTop: "-8px" }}>
        {label}
      </div>
    </div>
  );
}

// ── Verdict badge ─────────────────────────────────────
function VerdictBadge({ verdict }) {
  const cfg = {
    MALICIOUS:  { bg: "#450a0a", border: "#E24B4A", color: "#fca5a5", icon: "⚠" },
    SUSPICIOUS: { bg: "#451a03", border: "#F59E0B", color: "#fcd34d", icon: "?" },
    BENIGN:     { bg: "#052e16", border: "#10B981", color: "#6ee7b7", icon: "✓" },
  };
  const c = cfg[verdict] || cfg.SUSPICIOUS;
  return (
    <div style={{ background: c.bg, border: `1.5px solid ${c.border}`,
      borderRadius: "8px", padding: "10px 20px", display: "inline-flex",
      alignItems: "center", gap: "8px" }}>
      <span style={{ color: c.border, fontSize: "18px" }}>{c.icon}</span>
      <span style={{ color: c.color, fontSize: "16px", fontWeight: "700",
        fontFamily: "monospace", letterSpacing: "3px" }}>{verdict}</span>
    </div>
  );
}

// ── Threat card ───────────────────────────────────────
function ThreatCard({ threat }) {
  return (
    <div style={{ background: "#0f172a", border: "1px solid #1e293b",
      borderLeft: "3px solid #E24B4A", borderRadius: "6px",
      padding: "8px 12px", fontSize: "12px", color: "#e2e8f0", lineHeight: 1.5 }}>
      ▶ {threat}
    </div>
  );
}

// ── Source file card (collapsible) ────────────────────
function SourceFileCard({ result }) {
  const [open, setOpen] = useState(false);
  const icons  = { CRITICAL: "🔴", HIGH: "🟠", MEDIUM: "🟡", LOW: "🟢" };
  const colors = {
    CRITICAL: "#E24B4A", HIGH: "#F59E0B",
    MEDIUM: "#3b82f6",   LOW: "#10B981"
  };

  const topSeverity = result.findings?.reduce((top, f) => {
    const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    return (order[f.severity] ?? 4) < (order[top] ?? 4) ? f.severity : top;
  }, null);

  return (
    <div style={{
      border: `1px solid ${topSeverity ? colors[topSeverity] + "44" : "#1e293b"}`,
      borderRadius: "8px", marginBottom: "8px",
      background: "#0a0f1e", overflow: "hidden"
    }}>
      {/* Header */}
      <div onClick={() => setOpen(o => !o)} style={{
        display: "flex", alignItems: "center",
        justifyContent: "space-between",
        padding: "10px 14px", cursor: "pointer",
        borderBottom: open ? "1px solid #1e293b" : "none"
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
          <span style={{ fontSize: "13px" }}>📄</span>
          <span style={{ fontSize: "12px", fontWeight: "700",
            color: "#e2e8f0", fontFamily: "monospace" }}>
            {result.file}
          </span>
          {topSeverity && (
            <span style={{
              fontSize: "10px", padding: "2px 8px", borderRadius: "4px",
              fontWeight: "700",
              background: colors[topSeverity] + "22",
              color: colors[topSeverity],
              border: `1px solid ${colors[topSeverity]}44`
            }}>
              {icons[topSeverity]} {topSeverity}
            </span>
          )}
          <span style={{ fontSize: "10px", color: "#475569" }}>
            {result.findings?.length || 0} finding{result.findings?.length !== 1 ? "s" : ""}
          </span>
        </div>
        <span style={{
          color: "#475569", fontSize: "12px",
          display: "inline-block",
          transform: open ? "rotate(180deg)" : "rotate(0deg)",
          transition: "transform 0.2s"
        }}>▼</span>
      </div>

      {/* Body */}
      {open && (
        <div style={{ padding: "12px 14px" }}>
          {!result.findings?.length ? (
            <div style={{ fontSize: "12px", color: "#475569" }}>✓ No findings</div>
          ) : (
            result.findings.map((f, i) => (
              <div key={i} style={{
                marginBottom: "14px",
                borderBottom: i < result.findings.length - 1
                  ? "1px solid #0f172a" : "none",
                paddingBottom: "14px"
              }}>
                {/* Finding header */}
                <div style={{ display: "flex", alignItems: "center",
                  gap: "8px", marginBottom: "6px" }}>
                  <span>{icons[f.severity] || "⚪"}</span>
                  <span style={{ fontSize: "11px", fontWeight: "700",
                    color: colors[f.severity] || "#e2e8f0",
                    fontFamily: "monospace" }}>
                    {f.finding}
                  </span>
                  <span style={{
                    fontSize: "10px", padding: "1px 6px", borderRadius: "3px",
                    background: (colors[f.severity] || "#475569") + "22",
                    color: colors[f.severity] || "#475569"
                  }}>
                    {f.severity}
                  </span>
                </div>

                {/* Conclusion */}
                <div style={{
                  fontSize: "11px", color: "#94a3b8",
                  lineHeight: 1.6, marginBottom: "8px",
                  padding: "6px 10px", background: "#060f23",
                  borderRadius: "4px",
                  borderLeft: `2px solid ${colors[f.severity] || "#475569"}`
                }}>
                  <span style={{ fontSize: "9px", color: "#475569",
                    letterSpacing: "1px", display: "block",
                    marginBottom: "3px" }}>CONCLUSION</span>
                  {f.behavior}
                </div>

                {/* Suspicious code */}
                {f.code && (
                  <div>
                    <div style={{ fontSize: "9px", color: "#475569",
                      letterSpacing: "1px", marginBottom: "4px" }}>
                      SUSPICIOUS CODE
                    </div>
                    <pre style={{
                      background: "#020617", border: "1px solid #1e293b",
                      borderRadius: "4px", padding: "8px 10px",
                      fontSize: "10px", color: "#e2e8f0",
                      fontFamily: "monospace", overflowX: "auto",
                      whiteSpace: "pre-wrap", wordBreak: "break-all",
                      margin: 0, lineHeight: 1.6
                    }}>
                      {f.code}
                    </pre>
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}

// ── Main App ──────────────────────────────────────────
export default function App() {
  const [dragging, setDragging] = useState(false);
  const [loading,  setLoading]  = useState(false);
  const [progress, setProgress] = useState(0);
  const [step,     setStep]     = useState("");
  const [result,   setResult]   = useState(null);
  const [error,    setError]    = useState(null);
  const [history,  setHistory]  = useState([]);
  const fileRef = useRef();

  const steps = [
    "Checking VirusTotal reputation...",
    "Uploading APK to MobSF...",
    "Running static analysis...",
    "Fetching analysis report...",
    "Running GenAI fraud analysis...",
    "Analyzing source code...",
    "Generating PDF report...",
  ];

  async function analyzeFile(file) {
    if (!file?.name.endsWith(".apk")) {
      setError("Only .apk files are accepted.");
      return;
    }
    setError(null);
    setResult(null);
    setLoading(true);
    setProgress(0);

    for (let i = 0; i < steps.length; i++) {
      setStep(steps[i]);
      setProgress(Math.round(((i + 1) / steps.length) * 85));
      await new Promise(r => setTimeout(r, 800));
    }

    try {
      const form = new FormData();
      form.append("file", file);
      const res = await axios.post(`${API}/analyze`, form, {
        headers: { "Content-Type": "multipart/form-data" }
      });
      setProgress(100);
      setStep("Complete!");
      setResult(res.data);
      setHistory(h => [res.data, ...h].slice(0, 10));
    } catch (e) {
      setError(e.response?.data?.detail || e.message);
    } finally {
      setLoading(false);
    }
  }

  function onDrop(e) {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files[0];
    if (file) analyzeFile(file);
  }

  function onFileChange(e) {
    const file = e.target.files[0];
    if (file) analyzeFile(file);
  }

  const verdictColor = v =>
    v === "MALICIOUS" ? "#E24B4A" : v === "SUSPICIOUS" ? "#F59E0B" : "#10B981";

  return (
    <div style={{ minHeight: "100vh", background: "#020617",
      color: "#e2e8f0", fontFamily: "'Courier New', monospace" }}>

      {/* ── HEADER ── */}
      <div style={{
        background: "linear-gradient(135deg,#003087 0%,#001a4d 100%)",
        borderBottom: "1px solid #1e3a8a", padding: "16px 32px",
        display: "flex", alignItems: "center", justifyContent: "space-between"
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: "14px" }}>
          <div style={{ width: "40px", height: "40px", background: "#C8102E",
            borderRadius: "8px", display: "flex", alignItems: "center",
            justifyContent: "center", fontSize: "20px" }}>🏦</div>
          <div>
            <div style={{ fontSize: "16px", fontWeight: "700",
              letterSpacing: "2px", color: "#fff" }}>BANK OF INDIA</div>
            <div style={{ fontSize: "10px", color: "#93c5fd", letterSpacing: "3px" }}>
              APK FRAUD ANALYZER — CYBER SECURITY DIVISION
            </div>
          </div>
        </div>
        <div style={{ display: "flex", gap: "8px" }}>
          {["STATIC", "DYNAMIC", "AI", "VT"].map(t => (
            <div key={t} style={{ background: "#0f2d6b", border: "1px solid #1e3a8a",
              borderRadius: "4px", padding: "4px 10px",
              fontSize: "10px", color: "#93c5fd", letterSpacing: "1px" }}>{t}</div>
          ))}
        </div>
      </div>

      <div style={{ maxWidth: "1100px", margin: "0 auto", padding: "32px 24px" }}>

        {/* ── UPLOAD ZONE ── */}
        <div
          onDragOver={e => { e.preventDefault(); setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={onDrop}
          onClick={() => !loading && fileRef.current.click()}
          style={{
            border: `2px dashed ${dragging ? "#3b82f6" : "#1e3a8a"}`,
            borderRadius: "16px", padding: "48px 24px", textAlign: "center",
            cursor: loading ? "not-allowed" : "pointer", marginBottom: "24px",
            background: dragging ? "#0f1f3d" : "#060f23", transition: "all 0.2s"
          }}>
          <input ref={fileRef} type="file" accept=".apk"
            style={{ display: "none" }} onChange={onFileChange} />
          <div style={{ fontSize: "40px", marginBottom: "12px" }}>
            {loading ? "⚙️" : "📱"}
          </div>
          {loading ? (
            <div>
              <div style={{ color: "#93c5fd", fontSize: "13px",
                marginBottom: "16px", letterSpacing: "1px" }}>{step}</div>
              <div style={{ background: "#0f172a", borderRadius: "999px",
                height: "8px", overflow: "hidden",
                maxWidth: "400px", margin: "0 auto" }}>
                <div style={{ height: "100%", width: `${progress}%`,
                  background: "linear-gradient(90deg,#3b82f6,#06b6d4)",
                  borderRadius: "999px", transition: "width 0.5s ease" }} />
              </div>
              <div style={{ color: "#475569", fontSize: "11px",
                marginTop: "8px" }}>{progress}%</div>
            </div>
          ) : (
            <div>
              <div style={{ color: "#93c5fd", fontSize: "15px",
                fontWeight: "700", letterSpacing: "1px", marginBottom: "8px" }}>
                DROP APK FILE HERE
              </div>
              <div style={{ color: "#475569", fontSize: "12px" }}>
                or click to browse · .apk files only
              </div>
            </div>
          )}
        </div>

        {/* ── ERROR ── */}
        {error && (
          <div style={{ background: "#450a0a", border: "1px solid #E24B4A",
            borderRadius: "8px", padding: "12px 16px", color: "#fca5a5",
            fontSize: "13px", marginBottom: "24px" }}>
            ⚠ {error}
          </div>
        )}

        {/* ── RESULT ── */}
        {result && (
          <div style={{ marginBottom: "32px" }}>

            {/* Top row */}
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr",
              gap: "16px", marginBottom: "16px" }}>

              <div style={{ background: "#060f23", border: "1px solid #1e293b",
                borderRadius: "12px", padding: "20px", textAlign: "center" }}>
                <div style={{ fontSize: "10px", color: "#475569",
                  letterSpacing: "2px", marginBottom: "12px" }}>VERDICT</div>
                <VerdictBadge verdict={result.verdict} />
                <div style={{ marginTop: "10px", fontSize: "11px",
                  color: "#64748b" }}>Confidence: {result.confidence}%</div>
              </div>

              <div style={{ background: "#060f23", border: "1px solid #1e293b",
                borderRadius: "12px", padding: "20px", textAlign: "center" }}>
                <div style={{ fontSize: "10px", color: "#475569",
                  letterSpacing: "2px", marginBottom: "4px" }}>RISK SCORE</div>
                <RiskGauge score={result.risk_score} />
              </div>

              <div style={{ background: "#060f23", border: "1px solid #1e293b",
                borderRadius: "12px", padding: "20px" }}>
                <div style={{ fontSize: "10px", color: "#475569",
                  letterSpacing: "2px", marginBottom: "12px" }}>APP INFO</div>
                {[
                  ["Name",        result.app_name],
                  ["Package",     result.package_name],
                  ["Category",    result.fraud_category],
                  ["Permissions", `${result.dangerous_permissions} dangerous`],
                ].map(([k, v]) => (
                  <div key={k} style={{ display: "flex",
                    justifyContent: "space-between", fontSize: "11px",
                    padding: "4px 0", borderBottom: "1px solid #0f172a" }}>
                    <span style={{ color: "#64748b" }}>{k}</span>
                    <span style={{ color: "#e2e8f0", maxWidth: "160px",
                      textAlign: "right", wordBreak: "break-all" }}>{v}</span>
                  </div>
                ))}
              </div>
            </div>

            {/* Summary + threats */}
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr",
              gap: "16px", marginBottom: "16px" }}>

              <div style={{ background: "#060f23", border: "1px solid #1e293b",
                borderRadius: "12px", padding: "20px" }}>
                <div style={{ fontSize: "10px", color: "#475569",
                  letterSpacing: "2px", marginBottom: "10px" }}>
                  EXECUTIVE SUMMARY
                </div>
                <div style={{ fontSize: "12px", color: "#cbd5e1",
                  lineHeight: 1.7 }}>{result.summary}</div>
                <div style={{ marginTop: "14px", padding: "10px",
                  background: "#0f172a", borderRadius: "8px",
                  borderLeft: "3px solid #E24B4A" }}>
                  <div style={{ fontSize: "10px", color: "#E24B4A",
                    letterSpacing: "1px", marginBottom: "4px" }}>
                    BANK CUSTOMER IMPACT
                  </div>
                  <div style={{ fontSize: "11px", color: "#94a3b8",
                    lineHeight: 1.6 }}>{result.bank_customer_impact}</div>
                </div>
              </div>

              <div style={{ background: "#060f23", border: "1px solid #1e293b",
                borderRadius: "12px", padding: "20px" }}>
                <div style={{ fontSize: "10px", color: "#475569",
                  letterSpacing: "2px", marginBottom: "10px" }}>KEY THREATS</div>
                <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                  {result.key_threats?.map((t, i) => (
                    <ThreatCard key={i} threat={t} />
                  ))}
                </div>
                <div style={{ marginTop: "12px" }}>
                  <div style={{ fontSize: "10px", color: "#475569",
                    letterSpacing: "2px", marginBottom: "8px" }}>MITRE ATT&CK</div>
                  {result.mitre_techniques?.map((t, i) => (
                    <div key={i} style={{ fontSize: "11px", color: "#7c3aed",
                      padding: "4px 0", borderBottom: "1px solid #0f172a" }}>
                      {t}
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Recommended action */}
            <div style={{ background: "#060f23", border: "1px solid #1e3a8a",
              borderRadius: "12px", padding: "20px", marginBottom: "16px",
              display: "flex", alignItems: "center",
              justifyContent: "space-between", gap: "16px" }}>
              <div style={{ flex: 1 }}>
                <div style={{ fontSize: "10px", color: "#475569",
                  letterSpacing: "2px", marginBottom: "6px" }}>
                  RECOMMENDED ACTION
                </div>
                <div style={{ fontSize: "12px", color: "#93c5fd",
                  lineHeight: 1.6 }}>{result.recommended_action}</div>
              </div>
              <a href={`${API}/report/${result.job_id}`} target="_blank"
                rel="noreferrer"
                style={{ background: "#003087", border: "1px solid #1e3a8a",
                  borderRadius: "8px", padding: "12px 20px", color: "#fff",
                  textDecoration: "none", fontSize: "12px", fontWeight: "700",
                  letterSpacing: "1px", whiteSpace: "nowrap", flexShrink: 0 }}>
                ⬇ PDF REPORT
              </a>
            </div>

            {/* ── SOURCE CODE ANALYSIS ── */}
            {result.source_findings?.length > 0 && (
              <div style={{ background: "#060f23", border: "1px solid #1e293b",
                borderRadius: "12px", padding: "20px" }}>

                {/* Section header */}
                <div style={{ display: "flex", alignItems: "center",
                  justifyContent: "space-between", marginBottom: "16px" }}>
                  <div style={{ fontSize: "10px", color: "#475569",
                    letterSpacing: "2px" }}>
                    SOURCE CODE ANALYSIS
                  </div>
                  <div style={{ display: "flex", gap: "8px" }}>
                    {[
                      ["CRITICAL", "#E24B4A", result.source_critical],
                      ["HIGH",     "#F59E0B", result.source_high],
                    ].map(([label, color, count]) => count > 0 && (
                      <span key={label} style={{
                        fontSize: "10px", padding: "2px 8px",
                        borderRadius: "4px", fontWeight: "700",
                        background: color + "22", color,
                        border: `1px solid ${color}44`
                      }}>
                        {count} {label}
                      </span>
                    ))}
                    <span style={{ fontSize: "10px", color: "#475569" }}>
                      {result.source_findings.length} files scanned
                    </span>
                  </div>
                </div>

                {/* File cards */}
                {result.source_findings.map((r, i) => (
                  <SourceFileCard key={i} result={r} />
                ))}
              </div>
            )}
          </div>
        )}

        {/* ── HISTORY ── */}
        {history.length > 0 && (
          <div style={{ background: "#060f23", border: "1px solid #1e293b",
            borderRadius: "12px", padding: "20px" }}>
            <div style={{ fontSize: "10px", color: "#475569",
              letterSpacing: "2px", marginBottom: "14px" }}>SCAN HISTORY</div>
            <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
              {history.map((h, i) => (
                <div key={i} style={{ display: "flex", alignItems: "center",
                  justifyContent: "space-between", padding: "8px 12px",
                  background: "#0a0f1e", borderRadius: "8px",
                  border: "1px solid #0f172a" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
                    <div style={{ width: "8px", height: "8px", borderRadius: "50%",
                      background: verdictColor(h.verdict), flexShrink: 0 }} />
                    <div>
                      <div style={{ fontSize: "12px", color: "#e2e8f0" }}>
                        {h.app_name || h.filename}
                      </div>
                      <div style={{ fontSize: "10px", color: "#475569" }}>
                        {h.package_name}
                      </div>
                    </div>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
                    <div style={{ fontSize: "11px", fontWeight: "700",
                      color: verdictColor(h.verdict) }}>{h.verdict}</div>
                    <div style={{ fontSize: "11px",
                      color: "#64748b" }}>{h.risk_score}/100</div>
                    <a href={`${API}/report/${h.job_id}`} target="_blank"
                      rel="noreferrer"
                      style={{ fontSize: "10px", color: "#3b82f6",
                        textDecoration: "none" }}>PDF</a>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}