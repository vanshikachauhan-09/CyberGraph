// CyberGraph Dashboard Pages
import { React, html, Icon, RiskBadge, ENTITY_COLORS, fmtTime, fmtShortTime, apiFetch } from "../utils.js";
import {
  BarDistChart,
  RiskDoughnutChart,
  ActivityTimelineChart,
  ServerAccessChart,
  ModelComparisonChart,
  ScoreBreakdownBars,
} from "../components/Charts.js";

// ---------------- A. OVERVIEW DASHBOARD ----------------
export function OverviewPage({ dashboard, onNavigate, onOpenAlert, onRunDemo, running }) {
  if (!dashboard) {
    return html`<div class="cg-card" style=${{ textAlign: "center", padding: "48px 24px" }}>
      <${Icon} name="shield-alert" size=${36} color="#22d3ee" />
      <h2 style=${{ marginTop: "12px" }}>Ready to Analyze Security Events</h2>
      <p style=${{ color: "#94a3b8", maxWidth: "480px", margin: "8px auto 20px" }}>
        Click below to generate simulated enterprise logs and run the full Graph + Isolation Forest + Temporal detection pipeline.
      </p>
      <button class="cg-btn cg-btn-primary" onClick=${onRunDemo} disabled=${running}>
        <${Icon} name="play" size=${15} /> Run CyberGraph Analysis
      </button>
    </div>`;
  }

  const s = dashboard.summary;
  const alerts = dashboard.alerts || [];
  const clusters = (dashboard.analytics && dashboard.analytics.coordinated_clusters_summary) || [];

  const kpis = [
    { label: "Monitored Accounts", val: s.monitored_accounts, sub: `${s.high_or_critical_alerts} high/critical alerts`, icon: "users", accent: "linear-gradient(90deg,#3b82f6,#22d3ee)" },
    { label: "Devices Tracked", val: s.total_devices, sub: `${s.new_relationships} new graph links`, icon: "monitor", accent: "linear-gradient(90deg,#22d3ee,#06b6d4)" },
    { label: "Servers & DBs", val: s.total_servers, sub: `${s.graph_stats.communities_detected} communities`, icon: "server", accent: "linear-gradient(90deg,#8b5cf6,#6366f1)" },
    { label: "Events Analyzed", val: s.events_analyzed.toLocaleString(), sub: s.baseline_events ? `+ ${s.baseline_events.toLocaleString()} baseline` : "Single window", icon: "activity", accent: "linear-gradient(90deg,#0ea5e9,#3b82f6)" },
    { label: "Suspicious Events", val: s.suspicious_events.toLocaleString(), sub: `${s.correlated_suspicious_events} correlated`, icon: "alert-triangle", accent: "linear-gradient(90deg,#f59e0b,#f97316)" },
    { label: "Active Investigations", val: s.active_investigations, sub: `${s.coordinated_clusters} coordinated cluster(s)`, icon: "shield-alert", accent: "linear-gradient(90deg,#ef4444,#f97316)" },
  ];

  return html`<div style=${{ display: "flex", flexDirection: "column", gap: "18px" }}>
    ${dashboard.is_simulated ? html`<div class="cg-notice">
      <${Icon} name="flask-conical" size=${16} color="#a78bfa" />
      <span><strong>Simulated Prototype Data:</strong> Events and alerts below are synthetically generated for demonstration and human analyst triage — not real-world security incidents. Risk scores are prioritization metrics (0–100), not calibrated probabilities.</span>
    </div>` : null}

    <div class="cg-kpi-grid">
      ${kpis.map(
        (k) => html`<div key=${k.label} class="cg-kpi" style=${{ "--kpi-accent": k.accent }}>
          <div class="cg-kpi-label">
            <span>${k.label}</span>
            <${Icon} name=${k.icon} size=${14} color="#64748b" />
          </div>
          <div class="cg-kpi-val font-mono">${k.val}</div>
          <div class="cg-kpi-sub">${k.sub}</div>
        </div>`
      )}
    </div>

    <div class="cg-grid-2">
      <div class="cg-card">
        <div style=${{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "10px" }}>
          <h3 class="cg-card-title" style=${{ margin: 0 }}>
            <${Icon} name="bar-chart-3" size=${15} color="#22d3ee" /> Account Risk Score Distribution
          </h3>
          <span class="font-mono" style=${{ fontSize: "11px", color: "#64748b" }}>
            R = ${dashboard.config.normalized_weights.alpha}A + ${dashboard.config.normalized_weights.beta}G + ${dashboard.config.normalized_weights.gamma}T
          </span>
        </div>
        <${BarDistChart} bins=${dashboard.analytics.risk_distribution} label="Accounts" color="risk" height=${230} />
      </div>

      <div class="cg-card">
        <h3 class="cg-card-title">
          <${Icon} name="pie-chart" size=${15} color="#8b5cf6" /> Risk Categories
        </h3>
        <${RiskDoughnutChart} counts=${s.risk_category_counts} height=${230} />
      </div>
    </div>

    <div class="cg-grid-2">
      <div class="cg-card">
        <div style=${{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "10px" }}>
          <h3 class="cg-card-title" style=${{ margin: 0 }}>
            <${Icon} name="shield-alert" size=${15} color="#ef4444" /> Recent Investigation Alerts
          </h3>
          <button class="cg-btn cg-btn-sm" onClick=${() => onNavigate("investigations")}>
            View All (${alerts.length}) <${Icon} name="arrow-right" size=${13} />
          </button>
        </div>
        <div class="cg-table-wrap">
          <table class="cg-table">
            <thead>
              <tr>
                <th>Alert</th>
                <th>Type</th>
                <th>Risk</th>
                <th>Entities</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              ${alerts.slice(0, 7).map((a) => html`<tr key=${a.alert_id} class="cg-row-click" onClick=${() => onOpenAlert(a.alert_id)}>
                <td>
                  <div class="font-mono" style=${{ fontWeight: 700, color: "#67e8f9", fontSize: "12px" }}>${a.alert_id}</div>
                  <div style=${{ color: "#cbd5e1", fontSize: "11.5px", maxWidth: "240px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>${a.title}</div>
                </td>
                <td>
                  <span class="cg-badge ${a.alert_type === "coordinated_cluster" ? "badge-sim" : "badge-blue"}">
                    ${a.alert_type === "coordinated_cluster" ? "Coordinated" : "Account"}
                  </span>
                </td>
                <td><${RiskBadge} category=${a.risk_category} score=${a.risk_score} /></td>
                <td class="font-mono" style=${{ fontSize: "11.5px", color: "#94a3b8" }}>${a.involved_accounts.length} acct · ${a.involved_devices.length} dev</td>
                <td><span class="cg-badge badge-slate">${a.status}</span></td>
              </tr>`)}
              ${alerts.length === 0 ? html`<tr><td colSpan="5" style=${{ textAlign: "center", color: "#64748b", padding: "20px" }}>No alerts generated above current threshold.</td></tr>` : null}
            </tbody>
          </table>
        </div>
      </div>

      <div class="cg-card">
        <div style=${{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "10px" }}>
          <h3 class="cg-card-title" style=${{ margin: 0 }}>
            <${Icon} name="git-branch" size=${15} color="#f97316" /> Coordinated Clusters Detected
          </h3>
          <button class="cg-btn cg-btn-sm" onClick=${() => onNavigate("graph")}>
            Open Graph <${Icon} name="network" size=${13} />
          </button>
        </div>
        <div style=${{ display: "flex", flexDirection: "column", gap: "10px" }}>
          ${clusters.map((c) => {
            const matching = alerts.find((a) => a.cluster_id === c.cluster_id);
            return html`<div
              key=${c.cluster_id}
              class="cg-row-click"
              onClick=${() => matching && onOpenAlert(matching.alert_id)}
              style=${{ padding: "12px 14px", borderRadius: "10px", background: "rgba(6,11,22,0.65)", border: "1px solid rgba(239,68,68,0.25)" }}
            >
              <div style=${{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "6px" }}>
                <span class="font-mono" style=${{ fontWeight: 700, color: "#fca5a5", fontSize: "12.5px" }}>${c.cluster_id} · ${c.event_count} events (${c.duration_minutes} min)</span>
                <${RiskBadge} category=${c.cluster_score >= 75 ? "Critical" : (c.cluster_score >= 55 ? "High" : "Medium")} score=${c.cluster_score} />
              </div>
              <div style=${{ fontSize: "12px", color: "#cbd5e1", marginBottom: "4px" }}>
                <strong>Accounts:</strong> <span class="font-mono">${c.accounts.join(", ")}</span>
              </div>
              <div style=${{ fontSize: "11.5px", color: "#94a3b8" }}>
                ${c.shared_devices.length ? html`Pivot: <span class="font-mono" style=${{ color: "#67e8f9" }}>${c.shared_devices.join(", ")}</span> · ` : null}
                ${c.sensitive_resources.length ? html`Target: <span class="font-mono" style=${{ color: "#fca5a5" }}>${c.sensitive_resources.slice(0, 3).join(", ")}</span>` : null}
              </div>
            </div>`;
          })}
          ${clusters.length === 0 ? html`<div style=${{ color: "#64748b", fontSize: "12.5px", padding: "14px 0" }}>No multi-entity coordinated clusters met corroboration criteria in this run.</div>` : null}
        </div>
      </div>
    </div>

    <div class="cg-card">
      <h3 class="cg-card-title">
        <${Icon} name="trending-up" size=${15} color="#3b82f6" /> Activity Over Time (2-Hour Buckets)
      </h3>
      <${ActivityTimelineChart} series=${dashboard.analytics.activity_timeline} height=${220} />
    </div>
  </div>`;
}

// ---------------- C. THREAT INVESTIGATIONS ----------------
export function InvestigationsPage({ alerts, onOpenAlert }) {
  const [catFilter, setCatFilter] = React.useState("All");
  const [statusFilter, setStatusFilter] = React.useState("All");
  const [typeFilter, setTypeFilter] = React.useState("All");
  const [query, setQuery] = React.useState("");

  const filtered = (alerts || []).filter((a) => {
    if (catFilter !== "All" && a.risk_category !== catFilter) return false;
    if (statusFilter !== "All" && a.status !== statusFilter) return false;
    if (typeFilter !== "All" && a.alert_type !== typeFilter) return false;
    if (query.trim()) {
      const q = query.toLowerCase();
      const hay = `${a.alert_id} ${a.title} ${a.involved_accounts.join(" ")} ${a.involved_devices.join(" ")} ${a.related_servers.join(" ")}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  return html`<div style=${{ display: "flex", flexDirection: "column", gap: "16px" }}>
    <div class="cg-card" style=${{ display: "flex", flexWrap: "wrap", gap: "10px", alignItems: "center", justifyContent: "space-between", padding: "14px 18px" }}>
      <div style=${{ display: "flex", flexWrap: "wrap", gap: "8px", alignItems: "center" }}>
        <input class="cg-input" placeholder="Search alert, user, device, server..." value=${query} onInput=${(e) => setQuery(e.target.value)} style=${{ minWidth: "240px" }} />
        <select class="cg-select" value=${typeFilter} onChange=${(e) => setTypeFilter(e.target.value)}>
          <option value="All">All Alert Types</option>
          <option value="coordinated_cluster">Coordinated Clusters</option>
          <option value="individual_anomaly">Individual Account</option>
        </select>
        <select class="cg-select" value=${catFilter} onChange=${(e) => setCatFilter(e.target.value)}>
          <option value="All">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>
        <select class="cg-select" value=${statusFilter} onChange=${(e) => setStatusFilter(e.target.value)}>
          <option value="All">All Statuses</option>
          <option value="New">New</option>
          <option value="Investigating">Investigating</option>
          <option value="Resolved">Resolved</option>
          <option value="False Positive">False Positive</option>
        </select>
      </div>
      <div class="font-mono" style=${{ fontSize: "12px", color: "#94a3b8" }}>${filtered.length} of ${(alerts || []).length} alerts</div>
    </div>

    <div class="cg-card">
      <div class="cg-table-wrap">
        <table class="cg-table">
          <thead>
            <tr>
              <th>Alert ID</th>
              <th>Title & Primary Reason</th>
              <th>Type</th>
              <th>Risk Score</th>
              <th>Involved Entities</th>
              <th>Window</th>
              <th>Status</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            ${filtered.map((a) => html`<tr key=${a.alert_id} class="cg-row-click" onClick=${() => onOpenAlert(a.alert_id)}>
              <td class="font-mono" style=${{ fontWeight: 700, color: "#67e8f9" }}>${a.alert_id}</td>
              <td>
                <div style=${{ fontWeight: 600, color: "#f1f5f9" }}>${a.title}</div>
                <div style=${{ fontSize: "11.5px", color: "#94a3b8", marginTop: "2px", maxWidth: "340px" }}>${(a.reasons && a.reasons[0]) || ""}</div>
              </td>
              <td>
                <span class="cg-badge ${a.alert_type === "coordinated_cluster" ? "badge-sim" : "badge-blue"}">
                  ${a.alert_type === "coordinated_cluster" ? "Coordinated" : "Individual"}
                </span>
              </td>
              <td><${RiskBadge} category=${a.risk_category} score=${a.risk_score} /></td>
              <td class="font-mono" style=${{ fontSize: "11.5px", color: "#cbd5e1" }}>
                <div>${a.involved_accounts.slice(0, 3).join(", ")}${a.involved_accounts.length > 3 ? ` +${a.involved_accounts.length - 3}` : ""}</div>
                <div style=${{ color: "#64748b", fontSize: "10.5px" }}>${a.involved_devices.length} dev · ${a.related_servers.length} srv</div>
              </td>
              <td class="font-mono" style=${{ fontSize: "11px", color: "#94a3b8", whiteSpace: "nowrap" }}>
                ${fmtShortTime(a.timestamps.first_seen)}<br />
                <span style=${{ color: "#64748b" }}>${a.timestamps.duration_minutes} min</span>
              </td>
              <td><span class="cg-badge ${a.status === "Resolved" ? "badge-low" : (a.status === "Investigating" ? "badge-cyan" : "badge-slate")}">${a.status}</span></td>
              <td><button class="cg-btn cg-btn-sm">Inspect</button></td>
            </tr>`)}
            ${filtered.length === 0 ? html`<tr><td colSpan="8" style=${{ textAlign: "center", color: "#64748b", padding: "28px" }}>No alerts match the active filters.</td></tr>` : null}
          </tbody>
        </table>
      </div>
    </div>
  </div>`;
}

// ---------------- D. ALERT DETAILS ----------------
export function AlertDetailPage({ alert, runId, onBack, onHighlightGraph, onAlertUpdated }) {
  const [status, setStatus] = React.useState(alert ? alert.status : "New");
  const [notes, setNotes] = React.useState(alert ? (alert.analyst_notes || "") : "");
  const [saving, setSaving] = React.useState(false);
  const [savedMsg, setSavedMsg] = React.useState("");

  React.useEffect(() => {
    if (alert) {
      setStatus(alert.status);
      setNotes(alert.analyst_notes || "");
      setSavedMsg("");
    }
  }, [alert && alert.alert_id]);

  if (!alert) {
    return html`<div class="cg-card" style=${{ padding: "32px", textAlign: "center" }}>
      <div style=${{ color: "#94a3b8", marginBottom: "12px" }}>Select an alert from Threat Investigations to inspect its full evidence chain.</div>
      <button class="cg-btn" onClick=${onBack}><${Icon} name="arrow-left" size=${14} /> Go to Investigations</button>
    </div>`;
  }

  const saveStatus = async () => {
    setSaving(true);
    setSavedMsg("");
    try {
      const qs = runId ? `?run_id=${encodeURIComponent(runId)}` : "";
      const updated = await apiFetch(`/api/alerts/${encodeURIComponent(alert.alert_id)}/status${qs}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status, analyst_notes: notes }),
      });
      onAlertUpdated(updated);
      setSavedMsg("Saved to investigation log.");
    } catch (err) {
      setSavedMsg(`Error: ${err.message}`);
    } finally {
      setSaving(false);
    }
  };

  return html`<div style=${{ display: "flex", flexDirection: "column", gap: "18px" }}>
    <div style=${{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "10px" }}>
      <button class="cg-btn cg-btn-sm" onClick=${onBack}><${Icon} name="arrow-left" size=${14} /> Back to Investigations</button>
      <button class="cg-btn cg-btn-purple cg-btn-sm" onClick=${() => onHighlightGraph(alert)}>
        <${Icon} name="network" size=${14} /> Highlight Path in Graph
      </button>
    </div>

    <div class="cg-card">
      <div style=${{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: "16px", alignItems: "flex-start" }}>
        <div>
          <div style=${{ display: "flex", alignItems: "center", gap: "9px", flexWrap: "wrap", marginBottom: "6px" }}>
            <span class="font-mono" style=${{ color: "#67e8f9", fontWeight: 700, fontSize: "14px" }}>${alert.alert_id}</span>
            <span class="cg-badge ${alert.alert_type === "coordinated_cluster" ? "badge-sim" : "badge-blue"}">
              ${alert.alert_type === "coordinated_cluster" ? "Coordinated Threat Cluster" : "Individual Account Anomaly"}
            </span>
            ${alert.simulated ? html`<span class="cg-badge badge-sim">Simulated Data</span>` : null}
          </div>
          <h2 style=${{ margin: "0 0 6px 0", fontSize: "20px", fontWeight: 700 }}>${alert.title}</h2>
          <div style=${{ fontSize: "12px", color: "#94a3b8" }}>
            ${alert.note} · Window: <span class="font-mono">${fmtTime(alert.timestamps.first_seen)}</span> → <span class="font-mono">${fmtTime(alert.timestamps.last_seen)}</span> (${alert.timestamps.duration_minutes} min)
          </div>
        </div>
        <div style=${{ textAlign: "right" }}>
          <div style=${{ fontSize: "10.5px", color: "#94a3b8", textTransform: "uppercase", letterSpacing: "0.06em" }}>Prioritization Score</div>
          <div class="font-mono" style=${{ fontSize: "36px", fontWeight: 800, lineHeight: 1.05, color: alert.risk_score >= 75 ? "#f87171" : (alert.risk_score >= 55 ? "#fb923c" : "#fbbf24") }}>
            ${alert.risk_score.toFixed(1)}<span style=${{ fontSize: "16px", color: "#64748b" }}>/100</span>
          </div>
          <div style=${{ marginTop: "4px" }}><${RiskBadge} category=${alert.risk_category} /></div>
        </div>
      </div>
    </div>

    <div class="cg-grid-2">
      <div class="cg-card">
        <h3 class="cg-card-title"><${Icon} name="help-circle" size=${15} color="#22d3ee" /> Why CyberGraph Flagged This</h3>
        <ul style=${{ margin: 0, paddingLeft: "18px", display: "flex", flexDirection: "column", gap: "7px", fontSize: "13px", color: "#e2e8f0" }}>
          ${(alert.reasons || []).map((r, i) => html`<li key=${i}>${r}</li>`)}
        </ul>
        <div style=${{ marginTop: "16px", paddingTop: "14px", borderTop: "1px solid rgba(148,163,184,0.12)" }}>
          <div style=${{ fontSize: "11.5px", color: "#94a3b8", fontWeight: 600, marginBottom: "8px" }}>INVOLVED ENTITIES</div>
          <div style=${{ display: "flex", flexDirection: "column", gap: "6px", fontSize: "12px" }}>
            <div><span style=${{ color: "#64748b" }}>Accounts:</span> <span class="font-mono" style=${{ color: "#93c5fd" }}>${alert.involved_accounts.join(", ")}</span></div>
            <div><span style=${{ color: "#64748b" }}>Devices:</span> <span class="font-mono" style=${{ color: "#67e8f9" }}>${alert.involved_devices.join(", ")}</span></div>
            <div><span style=${{ color: "#64748b" }}>Servers:</span> <span class="font-mono" style=${{ color: "#c4b5fd" }}>${alert.related_servers.join(", ")}</span></div>
            <div><span style=${{ color: "#64748b" }}>IPs:</span> <span class="font-mono" style=${{ color: "#fdba74" }}>${alert.related_ips.join(", ")}</span></div>
          </div>
        </div>
      </div>

      <div class="cg-card">
        <h3 class="cg-card-title"><${Icon} name="sliders" size=${15} color="#8b5cf6" /> Risk Score Breakdown</h3>
        <${ScoreBreakdownBars} breakdown=${alert.score_breakdown} />
        <div style=${{ marginTop: "16px", paddingTop: "14px", borderTop: "1px solid rgba(148,163,184,0.12)" }}>
          <div style=${{ fontSize: "11.5px", color: "#94a3b8", fontWeight: 600, marginBottom: "8px" }}>ANALYST TRIAGE</div>
          <div style=${{ display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap", marginBottom: "8px" }}>
            <select class="cg-select" value=${status} onChange=${(e) => setStatus(e.target.value)}>
              <option value="New">New</option>
              <option value="Investigating">Investigating</option>
              <option value="Resolved">Resolved</option>
              <option value="False Positive">False Positive</option>
            </select>
            <button class="cg-btn cg-btn-primary cg-btn-sm" onClick=${saveStatus} disabled=${saving}>
              <${Icon} name="save" size=${13} /> ${saving ? "Saving..." : "Update Status"}
            </button>
            ${savedMsg ? html`<span style=${{ fontSize: "11.5px", color: savedMsg.startsWith("Error") ? "#fca5a5" : "#6ee7b7" }}>${savedMsg}</span>` : null}
          </div>
          <textarea class="cg-textarea" rows="2" style=${{ width: "100%" }} placeholder="Add analyst investigation notes..." value=${notes} onInput=${(e) => setNotes(e.target.value)} />
        </div>
      </div>
    </div>

    <div class="cg-card">
      <h3 class="cg-card-title"><${Icon} name="git-branch" size=${15} color="#ef4444" /> Possible Attack Path (Chronological Correlation)</h3>
      <div class="cg-path-chain">
        ${(alert.attack_path || []).map((step, i) => html`<div key=${i} style=${{ display: "inline-flex", alignItems: "center", gap: "6px" }}>
          <div class="cg-path-node" style=${{ borderColor: `${ENTITY_COLORS[step.source_type] || "#64748b"}66` }}>
            <span class="font-mono" style=${{ color: ENTITY_COLORS[step.source_type] || "#cbd5e1", fontWeight: 700, fontSize: "11.5px" }}>${step.source}</span>
            <span style=${{ fontSize: "9.5px", color: "#64748b", textTransform: "uppercase" }}>${step.source_type}</span>
          </div>
          <div style=${{ textAlign: "center", fontSize: "10px", color: "#94a3b8", padding: "0 2px" }}>
            <div class="font-mono" style=${{ color: "#f97316", fontSize: "9.5px" }}>${step.relationship}</div>
            <div>──▶</div>
          </div>
          <div class="cg-path-node" style=${{ borderColor: `${ENTITY_COLORS[step.target_type] || "#64748b"}66` }}>
            <span class="font-mono" style=${{ color: ENTITY_COLORS[step.target_type] || "#cbd5e1", fontWeight: 700, fontSize: "11.5px" }}>${step.target}</span>
            <span style=${{ fontSize: "9.5px", color: "#64748b", textTransform: "uppercase" }}>${step.target_type} · ${fmtShortTime(step.timestamp)}</span>
          </div>
        </div>`)}
      </div>
    </div>

    <div class="cg-grid-3">
      <div class="cg-card">
        <h3 class="cg-card-title"><${Icon} name="cpu" size=${15} color="#3b82f6" /> Behavioural Evidence (ML)</h3>
        <ul style=${{ margin: 0, paddingLeft: "17px", fontSize: "12.2px", color: "#cbd5e1", display: "flex", flexDirection: "column", gap: "6px" }}>
          ${(alert.behavioral_anomalies || []).length ? alert.behavioral_anomalies.map((x, i) => html`<li key=${i}>${x}</li>`) : html`<li style=${{ color: "#64748b" }}>No extreme isolated ML feature spikes.</li>`}
        </ul>
      </div>
      <div class="cg-card">
        <h3 class="cg-card-title"><${Icon} name="share-2" size=${15} color="#8b5cf6" /> Graph Evidence</h3>
        <ul style=${{ margin: 0, paddingLeft: "17px", fontSize: "12.2px", color: "#cbd5e1", display: "flex", flexDirection: "column", gap: "6px" }}>
          ${(alert.graph_evidence || []).length ? alert.graph_evidence.map((x, i) => html`<li key=${i}>${x}</li>`) : html`<li style=${{ color: "#64748b" }}>No novel edges recorded.</li>`}
        </ul>
      </div>
      <div class="cg-card">
        <h3 class="cg-card-title"><${Icon} name="clock" size=${15} color="#f59e0b" /> Temporal Evidence</h3>
        <ul style=${{ margin: 0, paddingLeft: "17px", fontSize: "12.2px", color: "#cbd5e1", display: "flex", flexDirection: "column", gap: "6px" }}>
          ${(alert.temporal_evidence || []).length ? alert.temporal_evidence.map((x, i) => html`<li key=${i}>${x}</li>`) : html`<li style=${{ color: "#64748b" }}>No abnormal time-window bursts.</li>`}
        </ul>
      </div>
    </div>

    <div class="cg-card">
      <h3 class="cg-card-title"><${Icon} name="check-circle-2" size=${15} color="#10b981" /> Recommended Investigation Steps</h3>
      <ol style=${{ margin: 0, paddingLeft: "20px", display: "flex", flexDirection: "column", gap: "7px", fontSize: "13px", color: "#e2e8f0" }}>
        ${(alert.recommended_steps || []).map((s, i) => html`<li key=${i}>${s}</li>`)}
      </ol>
    </div>

    <div class="cg-card">
      <h3 class="cg-card-title"><${Icon} name="list" size=${15} color="#22d3ee" /> Related Event Timeline</h3>
      <div class="cg-table-wrap">
        <table class="cg-table">
          <thead>
            <tr><th>Timestamp (UTC)</th><th>Account</th><th>Device</th><th>Source IP</th><th>Server</th><th>Resource</th><th>Activity</th><th>Status</th><th>Volume</th></tr>
          </thead>
          <tbody>
            ${(alert.timeline || []).map((ev, i) => html`<tr key=${i}>
              <td class="font-mono" style=${{ fontSize: "11px", whiteSpace: "nowrap" }}>${fmtShortTime(ev.timestamp)}</td>
              <td class="font-mono" style=${{ color: "#93c5fd" }}>${ev.user_id}</td>
              <td class="font-mono" style=${{ color: "#67e8f9" }}>${ev.device_id}</td>
              <td class="font-mono" style=${{ color: "#fdba74" }}>${ev.source_ip}</td>
              <td class="font-mono" style=${{ color: "#c4b5fd" }}>${ev.server_id}</td>
              <td class="font-mono">${ev.resource_accessed}</td>
              <td>${ev.activity_type}</td>
              <td><span class="cg-badge ${ev.login_status === "failed" ? "badge-critical" : "badge-low"}">${ev.login_status}</span></td>
              <td class="font-mono">${ev.data_volume_mb} MB</td>
            </tr>`)}
          </tbody>
        </table>
      </div>
    </div>
  </div>`;
}

// ---------------- E. DATA UPLOAD ----------------
export function DataUploadPage({ onAnalysisComplete }) {
  const fileRef = React.useRef(null);
  const [dragging, setDragging] = React.useState(false);
  const [uploading, setUploading] = React.useState(false);
  const [analyzing, setAnalyzing] = React.useState(false);
  const [useBaseline, setUseBaseline] = React.useState(false);
  const [uploadResult, setUploadResult] = React.useState(null);
  const [error, setError] = React.useState(null);

  const handleFile = async (file) => {
    if (!file) return;
    setUploading(true);
    setError(null);
    setUploadResult(null);
    try {
      const form = new FormData();
      form.append("file", file);
      const data = await apiFetch("/api/upload/csv", { method: "POST", body: form });
      setUploadResult(data);
    } catch (err) {
      setError({ message: err.message, details: err.details });
    } finally {
      setUploading(false);
    }
  };

  const runAnalysis = async () => {
    if (!uploadResult) return;
    setAnalyzing(true);
    setError(null);
    try {
      const res = await apiFetch("/api/analyze/upload", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          upload_id: uploadResult.upload_id,
          use_synthetic_baseline: useBaseline,
        }),
      });
      await onAnalysisComplete(res);
    } catch (err) {
      setError({ message: err.message, details: err.details });
    } finally {
      setAnalyzing(false);
    }
  };

  const q = uploadResult && uploadResult.quality;
  return html`<div style=${{ display: "flex", flexDirection: "column", gap: "18px" }}>
    <div class="cg-card">
      <div style=${{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: "10px", marginBottom: "14px" }}>
        <div>
          <h3 class="cg-card-title" style=${{ marginBottom: "4px" }}><${Icon} name="upload-cloud" size=${16} color="#22d3ee" /> Upload Security Activity Logs (CSV)</h3>
          <div style=${{ fontSize: "12.5px", color: "#94a3b8" }}>
            Required fields: <span class="font-mono" style=${{ color: "#cbd5e1" }}>timestamp, user_id, device_id, source_ip, destination_ip, server_id, resource_accessed, activity_type, login_status</span> (optional: <span class="font-mono">data_volume_mb</span>).
          </div>
        </div>
        <div style=${{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          <a class="cg-btn cg-btn-sm" href="/api/samples/events" download>
            <${Icon} name="download" size=${13} /> Sample Events CSV
          </a>
          <a class="cg-btn cg-btn-sm" href="/api/samples/normal" download>
            <${Icon} name="download" size=${13} /> Baseline Normal CSV
          </a>
        </div>
      </div>

      <div
        class="cg-dropzone ${dragging ? "dragging" : ""}"
        onClick=${() => fileRef.current && fileRef.current.click()}
        onDragOver=${(e) => { e.preventDefault(); setDragging(true); }}
        onDragLeave=${() => setDragging(false)}
        onDrop=${(e) => { e.preventDefault(); setDragging(false); handleFile(e.dataTransfer.files[0]); }}
      >
        <input ref=${fileRef} type="file" accept=".csv" style=${{ display: "none" }} onChange=${(e) => handleFile(e.target.files[0])} />
        <${Icon} name=${uploading ? "loader-2" : "file-spreadsheet"} size=${34} color="#22d3ee" className=${uploading ? "spin" : ""} />
        <div style=${{ marginTop: "10px", fontWeight: 600, fontSize: "14px" }}>
          ${uploading ? "Validating and preprocessing CSV..." : "Drop a security log CSV here or click to browse"}
        </div>
        <div style=${{ color: "#64748b", fontSize: "12px", marginTop: "4px" }}>
          Automatically checks headers, normalizes timestamps, strips any label columns, deduplicates rows, and previews clean data.
        </div>
      </div>
    </div>

    ${error ? html`<div class="cg-notice cg-notice-err" style=${{ flexDirection: "column", alignItems: "flex-start" }}>
      <div style=${{ display: "flex", gap: "8px", alignItems: "center", fontWeight: 600 }}>
        <${Icon} name="x-circle" size=${16} /> Validation Error: ${error.message}
      </div>
      ${error.details && error.details.missing_columns ? html`<div class="font-mono" style=${{ fontSize: "11.5px" }}>
        Missing: ${error.details.missing_columns.join(", ")} · Found: ${(error.details.found_columns || []).join(", ")}
      </div>` : null}
    </div>` : null}

    ${uploadResult ? html`<div style=${{ display: "flex", flexDirection: "column", gap: "16px" }}>
      <div class="cg-card">
        <div style=${{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: "12px", alignItems: "center", marginBottom: "14px" }}>
          <div>
            <h3 class="cg-card-title" style=${{ marginBottom: "2px" }}><${Icon} name="check-circle-2" size=${15} color="#10b981" /> Validation Report: ${uploadResult.filename}</h3>
            <div style=${{ fontSize: "11.5px", color: "#94a3b8" }}>Time range: <span class="font-mono">${fmtTime(q.time_range.start)}</span> → <span class="font-mono">${fmtTime(q.time_range.end)}</span></div>
          </div>
          <div style=${{ display: "flex", gap: "12px", alignItems: "center", flexWrap: "wrap" }}>
            <label style=${{ display: "flex", alignItems: "center", gap: "6px", fontSize: "12px", color: "#cbd5e1", cursor: "pointer" }}>
              <input type="checkbox" checked=${useBaseline} onChange=${(e) => setUseBaseline(e.target.checked)} />
              Compare vs synthetic baseline
            </label>
            <button class="cg-btn cg-btn-primary" onClick=${runAnalysis} disabled=${analyzing}>
              <${Icon} name=${analyzing ? "loader-2" : "play"} size=${15} className=${analyzing ? "spin" : ""} />
              ${analyzing ? "Running Pipeline..." : "Analyze Uploaded Dataset"}
            </button>
          </div>
        </div>

        <div class="cg-kpi-grid" style=${{ gridTemplateColumns: "repeat(5, minmax(0, 1fr))" }}>
          <div class="cg-kpi"><div class="cg-kpi-label">Original Rows</div><div class="cg-kpi-val font-mono">${q.original_rows}</div></div>
          <div class="cg-kpi"><div class="cg-kpi-label">Valid Rows</div><div class="cg-kpi-val font-mono" style=${{ color: "#34d399" }}>${q.valid_rows}</div></div>
          <div class="cg-kpi"><div class="cg-kpi-label">Duplicates Removed</div><div class="cg-kpi-val font-mono" style=${{ color: "#fbbf24" }}>${q.duplicates_removed}</div></div>
          <div class="cg-kpi"><div class="cg-kpi-label">Invalid Timestamps</div><div class="cg-kpi-val font-mono" style=${{ color: "#f87171" }}>${q.invalid_timestamps_dropped}</div></div>
          <div class="cg-kpi"><div class="cg-kpi-label">Entities</div><div class="cg-kpi-val font-mono" style=${{ fontSize: "18px" }}>${q.unique_users}u / ${q.unique_devices}d / ${q.unique_servers}s</div></div>
        </div>

        ${q.label_columns_stripped && q.label_columns_stripped.length ? html`<div class="cg-notice cg-notice-warn" style=${{ marginTop: "12px" }}>
          <${Icon} name="shield" size=${15} /> Label column(s) stripped automatically to prevent leakage into ML training: <span class="font-mono">${q.label_columns_stripped.join(", ")}</span>
        </div>` : null}
      </div>

      <div class="cg-card">
        <h3 class="cg-card-title"><${Icon} name="table" size=${15} color="#3b82f6" /> Cleaned Data Preview (First 12 Rows)</h3>
        <div class="cg-table-wrap">
          <table class="cg-table">
            <thead>
              <tr>${Object.keys(uploadResult.preview[0] || {}).map((col) => html`<th key=${col}>${col}</th>`)}</tr>
            </thead>
            <tbody>
              ${(uploadResult.preview || []).map((row, idx) => html`<tr key=${idx}>
                ${Object.values(row).map((v, j) => html`<td key=${j} class="font-mono" style=${{ fontSize: "11px", whiteSpace: "nowrap" }}>${String(v)}</td>`)}
              </tr>`)}
            </tbody>
          </table>
        </div>
      </div>
    </div>` : null}
  </div>`;
}

// ---------------- F. ANALYTICS & MODEL EVALUATION ----------------
export function AnalyticsPage({ dashboard }) {
  if (!dashboard) return html`<div class="cg-card">Run analysis first to view analytics.</div>`;
  const a = dashboard.analytics;
  const ev = dashboard.evaluation;

  return html`<div style=${{ display: "flex", flexDirection: "column", gap: "18px" }}>
    <div class="cg-grid-equal">
      <div class="cg-card">
        <h3 class="cg-card-title"><${Icon} name="bar-chart-2" size=${15} color="#3b82f6" /> Isolation Forest Anomaly Distribution (A)</h3>
        <${BarDistChart} bins=${a.anomaly_distribution} label="Accounts" color="#3b82f6cc" height=${220} />
      </div>
      <div class="cg-card">
        <h3 class="cg-card-title"><${Icon} name="bar-chart-3" size=${15} color="#22d3ee" /> Combined Risk Score Distribution (R)</h3>
        <${BarDistChart} bins=${a.risk_distribution} label="Accounts" color="risk" height=${220} />
      </div>
    </div>

    <div class="cg-grid-equal">
      <div class="cg-card">
        <h3 class="cg-card-title"><${Icon} name="server" size=${15} color="#8b5cf6" /> Server Access Patterns</h3>
        <${ServerAccessChart} servers=${a.server_access_patterns} height=${240} />
      </div>
      <div class="cg-card">
        <h3 class="cg-card-title"><${Icon} name="trending-up" size=${15} color="#22d3ee" /> Event Activity Over Time</h3>
        <${ActivityTimelineChart} series=${a.activity_timeline} height=${240} />
      </div>
    </div>

    <div class="cg-card">
      <h3 class="cg-card-title"><${Icon} name="users" size=${15} color="#f97316" /> Most Unusual Accounts (Top 12)</h3>
      <div class="cg-table-wrap">
        <table class="cg-table">
          <thead>
            <tr><th>Account</th><th>Dept / Role</th><th>ML (A)</th><th>Graph (G)</th><th>Temporal (T)</th><th>Combined (R)</th><th>New Links</th><th>Off-Hours</th><th>Top Feature Driver</th></tr>
          </thead>
          <tbody>
            ${(a.top_unusual_accounts || []).slice(0, 12).map((u) => html`<tr key=${u.user_id}>
              <td class="font-mono" style=${{ fontWeight: 700, color: "#67e8f9" }}>${u.user_id}</td>
              <td style=${{ fontSize: "11.5px", color: "#94a3b8" }}>${u.department} · ${u.role}</td>
              <td class="font-mono">${u.behavioral_score.toFixed(1)}</td>
              <td class="font-mono">${u.graph_score.toFixed(1)}</td>
              <td class="font-mono">${u.temporal_score.toFixed(1)}</td>
              <td><${RiskBadge} category=${u.risk_category} score=${u.risk_score} /></td>
              <td class="font-mono" style=${{ color: u.new_relationships > 0 ? "#fb923c" : "#64748b" }}>${u.new_relationships}</td>
              <td class="font-mono">${u.off_hours_count}</td>
              <td style=${{ fontSize: "11.5px", color: "#cbd5e1" }}>${u.top_contributions && u.top_contributions[0] ? `${u.top_contributions[0].label} (+${u.top_contributions[0].z_score}σ)` : "—"}</td>
            </tr>`)}
          </tbody>
        </table>
      </div>
    </div>

    <div class="cg-card">
      <h3 class="cg-card-title"><${Icon} name="link" size=${15} color="#22d3ee" /> New Relationships Detected vs Baseline (${(a.new_relationships || []).length})</h3>
      <div class="cg-table-wrap">
        <table class="cg-table">
          <thead><tr><th>Source</th><th>Relationship</th><th>Target</th><th>Frequency</th><th>Score</th><th>First Seen</th></tr></thead>
          <tbody>
            ${(a.new_relationships || []).slice(0, 14).map((r, i) => html`<tr key=${i}>
              <td class="font-mono" style=${{ color: ENTITY_COLORS[r.source_type] || "#cbd5e1" }}>${r.source_label}</td>
              <td class="font-mono" style=${{ color: "#94a3b8", fontSize: "11px" }}>${r.relationship_type}</td>
              <td class="font-mono" style=${{ color: r.target_sensitive ? "#fca5a5" : (ENTITY_COLORS[r.target_type] || "#cbd5e1") }}>${r.target_label} ${r.target_sensitive ? "★" : ""}</td>
              <td class="font-mono">${r.frequency}</td>
              <td><span class="cg-badge ${r.suspicious_score >= 60 ? "badge-critical" : (r.suspicious_score >= 40 ? "badge-high" : "badge-medium")}">${r.suspicious_score.toFixed(0)}</span></td>
              <td class="font-mono" style=${{ fontSize: "11px", color: "#64748b" }}>${fmtShortTime(r.first_seen)}</td>
            </tr>`)}
            ${(a.new_relationships || []).length === 0 ? html`<tr><td colSpan="6" style=${{ textAlign: "center", color: "#64748b", padding: "18px" }}>No baseline graph provided or no novel relationships detected.</td></tr>` : null}
          </tbody>
        </table>
      </div>
    </div>

    ${ev ? html`<div class="cg-card">
      <div style=${{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: "8px", marginBottom: "10px" }}>
        <h3 class="cg-card-title" style=${{ margin: 0 }}><${Icon} name="award" size=${15} color="#a78bfa" /> Model Evaluation Benchmark (Simulated Ground Truth)</h3>
        <span class="cg-badge badge-sim">Evaluated on ${ev.total_accounts_evaluated} accounts (${ev.actual_anomalous_accounts} anomalous)</span>
      </div>
      <div class="cg-notice cg-notice-warn" style=${{ marginBottom: "14px" }}>
        <${Icon} name="info" size=${15} />
        <span>${ev.disclaimer}</span>
      </div>

      <${ModelComparisonChart} models=${ev.models} height=${260} />

      <div class="cg-grid-3" style=${{ marginTop: "16px" }}>
        ${ev.models.map((m) => html`<div key=${m.id} style=${{ padding: "14px", borderRadius: "11px", background: "rgba(6,11,22,0.7)", border: "1px solid rgba(148,163,184,0.16)" }}>
          <div style=${{ fontWeight: 700, fontSize: "13px", color: "#f8fafc", marginBottom: "4px" }}>${m.name}</div>
          <div style=${{ fontSize: "11px", color: "#64748b", marginBottom: "10px" }}>${m.threshold}</div>
          <div style=${{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "6px", fontSize: "12px", marginBottom: "12px" }}>
            <div>Precision: <strong class="font-mono" style=${{ color: "#67e8f9" }}>${(m.precision * 100).toFixed(1)}%</strong></div>
            <div>Recall: <strong class="font-mono" style=${{ color: "#93c5fd" }}>${(m.recall * 100).toFixed(1)}%</strong></div>
            <div>F1 Score: <strong class="font-mono" style=${{ color: "#c4b5fd" }}>${(m.f1_score * 100).toFixed(1)}%</strong></div>
            <div>FPR: <strong class="font-mono" style=${{ color: "#fca5a5" }}>${(m.false_positive_rate * 100).toFixed(1)}%</strong></div>
          </div>
          <div style=${{ fontSize: "10.5px", color: "#94a3b8", marginBottom: "4px", fontWeight: 600 }}>CONFUSION MATRIX</div>
          <div class="font-mono" style=${{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "4px", fontSize: "11px", textAlign: "center" }}>
            <div style=${{ padding: "6px", borderRadius: "6px", background: "rgba(16,185,129,0.16)", color: "#6ee7b7" }}>TP: ${m.confusion_matrix.tp}</div>
            <div style=${{ padding: "6px", borderRadius: "6px", background: "rgba(239,68,68,0.14)", color: "#fca5a5" }}>FP: ${m.confusion_matrix.fp}</div>
            <div style=${{ padding: "6px", borderRadius: "6px", background: "rgba(245,158,11,0.14)", color: "#fde68a" }}>FN: ${m.confusion_matrix.fn}</div>
            <div style=${{ padding: "6px", borderRadius: "6px", background: "rgba(59,130,246,0.14)", color: "#93c5fd" }}>TN: ${m.confusion_matrix.tn}</div>
          </div>
        </div>`)}
      </div>
    </div>` : null}
  </div>`;
}

// ---------------- G. RISK SCORING CONFIG ----------------
export function ConfigPage({ config, onSaveConfig }) {
  const [form, setForm] = React.useState(config || { alpha: 0.4, beta: 0.35, gamma: 0.25, alert_threshold: 48, ml_only_threshold: 55, temporal_window_minutes: 30, coordinated_window_minutes: 45, low_max: 29.9, medium_max: 54.9, high_max: 74.9 });
  const [saving, setSaving] = React.useState(false);
  const [msg, setMsg] = React.useState("");

  React.useEffect(() => {
    if (config) setForm(config);
  }, [config]);

  const total = Math.max(0.001, Number(form.alpha) + Number(form.beta) + Number(form.gamma));
  const normA = (Number(form.alpha) / total).toFixed(2);
  const normB = (Number(form.beta) / total).toFixed(2);
  const normG = (Number(form.gamma) / total).toFixed(2);

  const handleSave = async () => {
    setSaving(true);
    setMsg("");
    try {
      await onSaveConfig({
        alpha: Number(form.alpha),
        beta: Number(form.beta),
        gamma: Number(form.gamma),
        low_max: Number(form.low_max),
        medium_max: Number(form.medium_max),
        high_max: Number(form.high_max),
        alert_threshold: Number(form.alert_threshold),
        ml_only_threshold: Number(form.ml_only_threshold),
        temporal_window_minutes: Number(form.temporal_window_minutes),
        coordinated_window_minutes: Number(form.coordinated_window_minutes),
      });
      setMsg("Configuration saved. Run CyberGraph Analysis to apply new weights.");
    } catch (err) {
      setMsg(`Error: ${err.message}`);
    } finally {
      setSaving(false);
    }
  };

  return html`<div class="cg-grid-2">
    <div class="cg-card">
      <h3 class="cg-card-title"><${Icon} name="sliders" size=${15} color="#22d3ee" /> Combined Risk Score Weights</h3>
      <div style=${{ fontSize: "12.5px", color: "#94a3b8", marginBottom: "16px" }}>
        Formula: <span class="font-mono" style=${{ color: "#67e8f9" }}>R = ${normA}·A + ${normB}·G + ${normG}·T</span> (weights auto-normalize to sum to 1.00).
      </div>

      ${[
        ["alpha", "α — Behavioural ML Weight (A)", "#3b82f6"],
        ["beta", "β — Graph Anomaly Weight (G)", "#8b5cf6"],
        ["gamma", "γ — Temporal Anomaly Weight (T)", "#f97316"],
      ].map(([key, label, col]) => html`<div key=${key} style=${{ marginBottom: "16px" }}>
        <div style=${{ display: "flex", justifyContent: "space-between", fontSize: "12.5px", marginBottom: "5px" }}>
          <span style=${{ color: "#e2e8f0" }}>${label}</span>
          <span class="font-mono" style=${{ color: col, fontWeight: 700 }}>${Number(form[key]).toFixed(2)}</span>
        </div>
        <input type="range" min="0" max="1" step="0.05" value=${form[key]} style=${{ width: "100%" }} onInput=${(e) => setForm({ ...form, [key]: parseFloat(e.target.value) })} />
      </div>`)}

      <div class="cg-notice" style=${{ marginTop: "12px" }}>
        <${Icon} name="info" size=${15} />
        <span>Risk is a prioritization score (0–100) for analyst triage, not a statistically calibrated probability of attack.</span>
      </div>
    </div>

    <div class="cg-card">
      <h3 class="cg-card-title"><${Icon} name="clock" size=${15} color="#8b5cf6" /> Time Windows & Alert Thresholds</h3>
      <div style=${{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px" }}>
        <div>
          <label style=${{ fontSize: "11.5px", color: "#94a3b8", display: "block", marginBottom: "5px" }}>Temporal Window (min)</label>
          <input class="cg-input font-mono" type="number" min="5" max="180" value=${form.temporal_window_minutes} style=${{ width: "100%" }} onInput=${(e) => setForm({ ...form, temporal_window_minutes: parseInt(e.target.value || "30", 10) })} />
        </div>
        <div>
          <label style=${{ fontSize: "11.5px", color: "#94a3b8", display: "block", marginBottom: "5px" }}>Coordinated Window (min)</label>
          <input class="cg-input font-mono" type="number" min="10" max="240" value=${form.coordinated_window_minutes} style=${{ width: "100%" }} onInput=${(e) => setForm({ ...form, coordinated_window_minutes: parseInt(e.target.value || "45", 10) })} />
        </div>
        <div>
          <label style=${{ fontSize: "11.5px", color: "#94a3b8", display: "block", marginBottom: "5px" }}>Alert Threshold (R)</label>
          <input class="cg-input font-mono" type="number" min="10" max="90" value=${form.alert_threshold} style=${{ width: "100%" }} onInput=${(e) => setForm({ ...form, alert_threshold: parseFloat(e.target.value || "48") })} />
        </div>
        <div>
          <label style=${{ fontSize: "11.5px", color: "#94a3b8", display: "block", marginBottom: "5px" }}>Isolation Forest Threshold (A)</label>
          <input class="cg-input font-mono" type="number" min="10" max="95" value=${form.ml_only_threshold} style=${{ width: "100%" }} onInput=${(e) => setForm({ ...form, ml_only_threshold: parseFloat(e.target.value || "55") })} />
        </div>
      </div>

      <div style=${{ marginTop: "20px", display: "flex", alignItems: "center", gap: "12px", flexWrap: "wrap" }}>
        <button class="cg-btn cg-btn-primary" onClick=${handleSave} disabled=${saving}>
          <${Icon} name="save" size=${15} /> ${saving ? "Saving..." : "Save Configuration"}
        </button>
        ${msg ? html`<span style=${{ fontSize: "12px", color: msg.startsWith("Error") ? "#fca5a5" : "#6ee7b7" }}>${msg}</span>` : null}
      </div>
    </div>
  </div>`;
}
