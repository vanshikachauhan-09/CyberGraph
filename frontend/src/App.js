// Main CyberGraph React Application Shell
import { React, ReactDOM, html, Icon, apiFetch, fmtTime } from "./utils.js";
import { NetworkGraphPage } from "./graph/NetworkGraph.js";
import {
  OverviewPage,
  InvestigationsPage,
  AlertDetailPage,
  DataUploadPage,
  AnalyticsPage,
  ConfigPage,
} from "./pages/Pages.js";

const PIPELINE_STEPS = [
  "Load / Generate Security Events",
  "Validate & Preprocess Logs",
  "Construct Graph & Compute Features",
  "Run Isolation Forest Anomaly Detection",
  "Perform Temporal Analysis",
  "Calculate Combined Risk Scores",
  "Identify Coordinated Threat Clusters",
  "Generate Explainable Alerts",
  "Evaluate Detection Models",
];

const NAV_ITEMS = [
  { id: "overview", label: "Overview Dashboard", icon: "layout-dashboard" },
  { id: "graph", label: "Network Graph", icon: "network" },
  { id: "investigations", label: "Threat Investigations", icon: "shield-alert", badge: true },
  { id: "detail", label: "Alert Details", icon: "file-search" },
  { id: "upload", label: "Data Upload", icon: "upload-cloud" },
  { id: "analytics", label: "Analytics & Eval", icon: "bar-chart-3" },
  { id: "config", label: "Risk Configuration", icon: "sliders" },
];

function App() {
  const [page, setPage] = React.useState("overview");
  const [dashboard, setDashboard] = React.useState(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [selectedAlertId, setSelectedAlertId] = React.useState(null);
  const [focusAlert, setFocusAlert] = React.useState(null);
  const [demoModal, setDemoModal] = React.useState(null); // {running, stages, activeIdx, error}

  const loadDashboard = React.useCallback(async (runId = null) => {
    setLoading(true);
    setError("");
    try {
      const url = runId ? `/api/dashboard?run_id=${encodeURIComponent(runId)}` : "/api/dashboard";
      const data = await apiFetch(url);
      setDashboard(data);
      if (data.alerts && data.alerts.length > 0 && !selectedAlertId) {
        setSelectedAlertId(data.alerts[0].alert_id);
      }
    } catch (err) {
      if (err.status !== 404) setError(err.message);
      setDashboard(null);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  const runDemoAnalysis = async () => {
    setDemoModal({ running: true, activeIdx: 0, stages: [], error: "" });
    // Animate progress stages visually while real backend executes
    let idx = 0;
    const timer = setInterval(() => {
      idx = Math.min(PIPELINE_STEPS.length - 1, idx + 1);
      setDemoModal((prev) => (prev && prev.running ? { ...prev, activeIdx: idx } : prev));
    }, 520);

    try {
      const res = await apiFetch("/api/analyze/demo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      clearInterval(timer);
      setDemoModal({ running: false, activeIdx: PIPELINE_STEPS.length, stages: res.stages || [], error: "", runId: res.run_id });
      const data = await apiFetch(`/api/dashboard?run_id=${encodeURIComponent(res.run_id)}`);
      setDashboard(data);
      setSelectedAlertId(data.alerts && data.alerts[0] ? data.alerts[0].alert_id : null);
      setFocusAlert(null);
      setPage("overview");
    } catch (err) {
      clearInterval(timer);
      setDemoModal({ running: false, activeIdx: idx, stages: [], error: err.message });
    }
  };

  const handleUploadComplete = async (res) => {
    await loadDashboard(res.run_id);
    setFocusAlert(null);
    setPage("overview");
  };

  const navigateTo = (nextPage) => {
    setPage(nextPage);
    window.scrollTo({ top: 0, behavior: "instant" });
  };

  const handleOpenAlert = (alertId) => {
    setSelectedAlertId(alertId);
    navigateTo("detail");
  };

  const handleHighlightGraph = (alert) => {
    setFocusAlert(alert);
    navigateTo("graph");
  };

  const handleAlertUpdated = (updatedAlert) => {
    setDashboard((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        alerts: prev.alerts.map((a) => (a.alert_id === updatedAlert.alert_id ? updatedAlert : a)),
      };
    });
  };

  const handleSaveConfig = async (cfgPayload) => {
    const saved = await apiFetch("/api/config", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(cfgPayload),
    });
    setDashboard((prev) => (prev ? { ...prev, config: saved } : prev));
  };

  const selectedAlert = dashboard && dashboard.alerts
    ? dashboard.alerts.find((a) => a.alert_id === selectedAlertId) || dashboard.alerts[0] || null
    : null;

  const pageTitles = {
    overview: ["Overview Dashboard", "Coordinated threat posture & real-time graph telemetry"],
    graph: ["Interactive Network Graph", "Explore entities, novel edges, communities & attack paths"],
    investigations: ["Threat Investigations", "Prioritized multi-entity & individual account alerts"],
    detail: ["Alert Details", "Explainable evidence chain, risk breakdown & triage workflow"],
    upload: ["Data Upload & Preprocessing", "Validate, preview & analyze enterprise CSV security logs"],
    analytics: ["Analytics & Model Evaluation", "Distributions, unusual accounts, new links & benchmarks"],
    config: ["Risk Scoring Configuration", "Adjust α, β, γ weights and temporal detection windows"],
  };
  const [title, subtitle] = pageTitles[page] || pageTitles.overview;

  return html`<div class="cg-shell">
    <aside class="cg-sidebar">
      <div class="cg-brand">
        <div class="cg-brand-icon"><${Icon} name="share-2" size=${20} color="#22d3ee" /></div>
        <div>
          <div style=${{ fontWeight: 800, fontSize: "16px", letterSpacing: "-0.02em", color: "#f8fafc" }}>
            Cyber<span style=${{ color: "#22d3ee" }}>Graph</span>
          </div>
          <div style=${{ fontSize: "10.5px", color: "#64748b", letterSpacing: "0.04em" }}>THREAT INTELLIGENCE</div>
        </div>
      </div>

      <nav class="cg-nav">
        ${NAV_ITEMS.map((item) => html`<button
          key=${item.id}
          class="cg-nav-btn ${page === item.id ? "active" : ""}"
          onClick=${() => navigateTo(item.id)}
        >
          <span style=${{ display: "flex", alignItems: "center", gap: "10px" }}>
            <${Icon} name=${item.icon} size=${16} color=${page === item.id ? "#22d3ee" : "#94a3b8"} />
            <span>${item.label}</span>
          </span>
          ${item.badge && dashboard && dashboard.summary.active_investigations > 0
            ? html`<span class="cg-badge badge-critical" style=${{ fontSize: "10px", padding: "1px 7px" }}>${dashboard.summary.active_investigations}</span>`
            : null}
        </button>`)}
      </nav>

      <div style=${{ padding: "12px", borderRadius: "10px", background: "rgba(15,23,42,0.7)", border: "1px solid rgba(56,189,248,0.12)", fontSize: "11px", color: "#94a3b8", lineHeight: 1.5 }}>
        <div style=${{ display: "flex", alignItems: "center", gap: "6px", color: "#e2e8f0", fontWeight: 600, marginBottom: "4px" }}>
          <span class="dot pulse" style=${{ background: "#10b981" }} /> Engine Status
        </div>
        ${dashboard ? html`<div>
          <div class="font-mono" style=${{ color: "#67e8f9", fontSize: "10.5px" }}>${dashboard.run_id}</div>
          <div style=${{ marginTop: "3px" }}>Model: Isolation Forest</div>
          <div>Graph: NetworkX · SQLite</div>
        </div>` : html`<div>Standby — awaiting analysis run</div>`}
      </div>
    </aside>

    <main class="cg-main">
      <header class="cg-topbar">
        <div>
          <div style=${{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
            <h1 style=${{ margin: 0, fontSize: "19px", fontWeight: 700, letterSpacing: "-0.015em" }}>${title}</h1>
            ${dashboard && dashboard.is_simulated ? html`<span class="cg-badge badge-sim">SIMULATED DATA</span>` : null}
          </div>
          <div style=${{ fontSize: "12px", color: "#94a3b8", marginTop: "2px" }}>
            ${subtitle}${dashboard ? ` · Updated ${fmtTime(dashboard.created_at)}` : ""}
          </div>
        </div>

        <div style=${{ display: "flex", alignItems: "center", gap: "10px" }}>
          <button class="cg-btn" onClick=${() => navigateTo("upload")}>
            <${Icon} name="upload" size=${14} /> Upload CSV
          </button>
          <button class="cg-btn cg-btn-primary" onClick=${runDemoAnalysis} disabled=${demoModal && demoModal.running}>
            <${Icon} name=${demoModal && demoModal.running ? "loader-2" : "zap"} size=${15} className=${demoModal && demoModal.running ? "spin" : ""} />
            Run CyberGraph Analysis
          </button>
        </div>
      </header>

      <div class="cg-content">
        ${error ? html`<div class="cg-notice cg-notice-err"><${Icon} name="alert-circle" size=${16} /> ${error}</div>` : null}
        ${loading && !dashboard
          ? html`<div style=${{ display: "flex", alignItems: "center", justifyContent: "center", padding: "80px 0", gap: "10px", color: "#94a3b8" }}>
              <${Icon} name="loader-2" size=${22} color="#22d3ee" className="spin" /> Loading CyberGraph intelligence engine...
            </div>`
          : null}

        ${!loading && page === "overview" ? html`<${OverviewPage} dashboard=${dashboard} onNavigate=${navigateTo} onOpenAlert=${handleOpenAlert} onRunDemo=${runDemoAnalysis} running=${demoModal && demoModal.running} />` : null}
        ${!loading && page === "graph" ? html`<${NetworkGraphPage} runId=${dashboard && dashboard.run_id} focusAlert=${focusAlert} onClearFocus=${() => setFocusAlert(null)} onOpenAlert=${handleOpenAlert} />` : null}
        ${!loading && page === "investigations" ? html`<${InvestigationsPage} alerts=${dashboard && dashboard.alerts} onOpenAlert=${handleOpenAlert} />` : null}
        ${!loading && page === "detail" ? html`<${AlertDetailPage} alert=${selectedAlert} runId=${dashboard && dashboard.run_id} onBack=${() => navigateTo("investigations")} onHighlightGraph=${handleHighlightGraph} onAlertUpdated=${handleAlertUpdated} />` : null}
        ${!loading && page === "upload" ? html`<${DataUploadPage} onAnalysisComplete=${handleUploadComplete} />` : null}
        ${!loading && page === "analytics" ? html`<${AnalyticsPage} dashboard=${dashboard} />` : null}
        ${!loading && page === "config" ? html`<${ConfigPage} config=${dashboard && dashboard.config} onSaveConfig=${handleSaveConfig} />` : null}
      </div>
    </main>

    ${demoModal ? html`<div class="cg-modal-backdrop">
      <div class="cg-modal">
        <div style=${{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "14px" }}>
          <h3 style=${{ margin: 0, display: "flex", alignItems: "center", gap: "9px", fontSize: "16px" }}>
            <${Icon} name=${demoModal.running ? "loader-2" : (demoModal.error ? "x-circle" : "check-circle-2")} size=${19} color=${demoModal.running ? "#22d3ee" : (demoModal.error ? "#ef4444" : "#10b981")} className=${demoModal.running ? "spin" : ""} />
            ${demoModal.running ? "Running CyberGraph Detection Pipeline..." : (demoModal.error ? "Analysis Failed" : "Analysis Complete")}
          </h3>
          ${!demoModal.running ? html`<button class="cg-btn cg-btn-sm" onClick=${() => setDemoModal(null)}>Close</button>` : null}
        </div>

        ${demoModal.error ? html`<div class="cg-notice cg-notice-err" style=${{ marginBottom: "12px" }}>${demoModal.error}</div>` : null}

        <div style=${{ display: "flex", flexDirection: "column", gap: "7px", maxHeight: "360px", overflowY: "auto" }}>
          ${(demoModal.stages && demoModal.stages.length > 0 ? demoModal.stages : PIPELINE_STEPS.map((name, i) => ({ stage: name, status: i < demoModal.activeIdx ? "completed" : (i === demoModal.activeIdx && demoModal.running ? "active" : "pending"), detail: "" }))).map((st, idx) => {
            const isDone = st.status === "completed";
            const isAct = st.status === "active";
            return html`<div key=${idx} class="cg-stage-item ${isDone ? "done" : (isAct ? "active" : "")}">
              <${Icon} name=${isDone ? "check-circle-2" : (isAct ? "loader-2" : "circle")} size=${15} color=${isDone ? "#10b981" : (isAct ? "#22d3ee" : "#475569")} className=${isAct ? "spin" : ""} style=${{ marginTop: "1px" }} />
              <div style=${{ flex: 1 }}>
                <div style=${{ display: "flex", justifyContent: "space-between", fontWeight: 600, color: isDone || isAct ? "#f1f5f9" : "#64748b" }}>
                  <span>${st.stage}</span>
                  ${st.duration_ms !== undefined ? html`<span class="font-mono" style=${{ fontSize: "10.5px", color: "#6ee7b7" }}>${st.duration_ms} ms</span>` : null}
                </div>
                ${st.detail ? html`<div style=${{ fontSize: "11px", color: "#94a3b8", marginTop: "2px" }}>${st.detail}</div>` : null}
              </div>
            </div>`;
          })}
        </div>

        ${!demoModal.running && !demoModal.error ? html`<div style=${{ marginTop: "16px", display: "flex", justifyContent: "flex-end", gap: "8px" }}>
          <button class="cg-btn" onClick=${() => { setDemoModal(null); setPage("graph"); }}>Explore Graph</button>
          <button class="cg-btn cg-btn-primary" onClick=${() => { setDemoModal(null); setPage("investigations"); }}>View Alerts</button>
        </div>` : null}
      </div>
    </div>` : null}
  </div>`;
}

const root = ReactDOM.createRoot(document.getElementById("root"));
root.render(html`<${App} />`);
