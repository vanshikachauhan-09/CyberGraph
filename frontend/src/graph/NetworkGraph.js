// Interactive Cytoscape.js Network Graph Page
import { React, html, Icon, ENTITY_COLORS, RiskBadge, apiFetch } from "../utils.js";

const TYPE_META = [
  { key: "account", label: "Accounts", color: ENTITY_COLORS.account, shape: "ellipse" },
  { key: "device", label: "Devices", color: ENTITY_COLORS.device, shape: "round-rectangle" },
  { key: "server", label: "Servers", color: ENTITY_COLORS.server, shape: "hexagon" },
  { key: "ip", label: "IP Addresses", color: ENTITY_COLORS.ip, shape: "diamond" },
  { key: "database", label: "Sensitive / DBs", color: ENTITY_COLORS.database, shape: "barrel" },
];

export function NetworkGraphPage({ runId, focusAlert, onClearFocus, onOpenAlert }) {
  const cyRef = React.useRef(null);
  const containerRef = React.useRef(null);
  const [graphData, setGraphData] = React.useState(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [activeTypes, setActiveTypes] = React.useState({
    account: true,
    device: true,
    server: true,
    ip: true,
    database: true,
  });
  const [suspiciousOnly, setSuspiciousOnly] = React.useState(false);
  const [highlightAttackPaths, setHighlightAttackPaths] = React.useState(true);
  const [layoutName, setLayoutName] = React.useState("cose");
  const [selectedNode, setSelectedNode] = React.useState(null);
  const [selectedNeighbors, setSelectedNeighbors] = React.useState([]);

  React.useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true);
      setError("");
      try {
        const params = new URLSearchParams();
        if (runId) params.set("run_id", runId);
        const enabled = Object.keys(activeTypes).filter((k) => activeTypes[k]);
        params.set("entity_type", enabled.length ? enabled.join(",") : "none");
        if (suspiciousOnly) params.set("suspicious_only", "true");
        const data = await apiFetch(`/api/graph?${params.toString()}`);
        if (!cancelled) setGraphData(data);
      } catch (err) {
        if (!cancelled) setError(err.message);
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    return () => { cancelled = true; };
  }, [runId, JSON.stringify(activeTypes), suspiciousOnly]);

  React.useEffect(() => {
    if (!containerRef.current || !graphData || !window.cytoscape) return;

    const focusEntities = new Set();
    const focusEdgePairs = new Set();
    if (focusAlert) {
      (focusAlert.involved_accounts || []).forEach((x) => focusEntities.add(x));
      (focusAlert.involved_devices || []).forEach((x) => focusEntities.add(x));
      (focusAlert.related_servers || []).forEach((x) => focusEntities.add(x));
      (focusAlert.related_ips || []).forEach((x) => focusEntities.add(x));
      (focusAlert.related_resources || []).forEach((x) => focusEntities.add(x));
      (focusAlert.attack_path || []).forEach((step) => {
        focusEdgePairs.add(`${step.source}->${step.target}`);
      });
    }

    const elements = [];
    const nodeIds = new Set();
    for (const n of graphData.nodes || []) {
      nodeIds.add(n.id);
      const isFocused = focusAlert ? focusEntities.has(n.raw_id) : false;
      const baseColor = n.is_sensitive && n.entity_type === "database"
        ? ENTITY_COLORS.database
        : (ENTITY_COLORS[n.entity_type] || "#64748b");
      const nodeSize = n.is_flagged
        ? 30
        : (n.entity_type === "server" || n.entity_type === "database" ? 26 : 20);
      elements.push({
        data: {
          ...n,
          displayColor: n.is_flagged && n.entity_type === "account" ? ENTITY_COLORS.flagged : baseColor,
          nodeSize,
          isFocused,
          dimmed: focusAlert && !isFocused,
        },
      });
    }
    for (const e of graphData.edges || []) {
      if (!nodeIds.has(e.source) || !nodeIds.has(e.target)) continue;
      const srcRaw = e.source.split(":").slice(1).join(":");
      const dstRaw = e.target.split(":").slice(1).join(":");
      const isFocusEdge = focusAlert ? focusEdgePairs.has(`${srcRaw}->${dstRaw}`) : false;
      elements.push({
        data: {
          ...e,
          isFocusEdge,
          isPathLit: highlightAttackPaths && (e.is_attack_path || isFocusEdge),
          dimmed: focusAlert && !isFocusEdge,
        },
      });
    }

    if (cyRef.current) {
      cyRef.current.destroy();
    }

    const cy = window.cytoscape({
      container: containerRef.current,
      elements,
      minZoom: 0.2,
      maxZoom: 3.2,
      wheelSensitivity: 0.22,
      style: [
        {
          selector: "node",
          style: {
            "background-color": "data(displayColor)",
            width: "data(nodeSize)",
            height: "data(nodeSize)",
            label: "data(label)",
            color: "#cbd5e1",
            "font-size": "9px",
            "min-zoomed-font-size": 7,
            "font-family": "JetBrains Mono, Consolas, monospace",
            "text-valign": "bottom",
            "text-margin-y": 5,
            "text-outline-color": "#060b16",
            "text-outline-width": 2,
            "border-width": 1.5,
            "border-color": "rgba(255,255,255,0.22)",
            "transition-property": "opacity, border-width, border-color",
            "transition-duration": "0.18s",
          },
        },
        { selector: 'node[entity_type = "device"]', style: { shape: "round-rectangle" } },
        { selector: 'node[entity_type = "server"]', style: { shape: "hexagon" } },
        { selector: 'node[entity_type = "ip"]', style: { shape: "diamond" } },
        { selector: 'node[entity_type = "database"]', style: { shape: "barrel" } },
        {
          selector: "node[?is_flagged]",
          style: {
            "border-color": "#fca5a5",
            "border-width": 3,
            "overlay-color": "#ef4444",
            "overlay-opacity": 0.12,
            "overlay-padding": 5,
          },
        },
        {
          selector: "node[?dimmed]",
          style: { opacity: 0.18 },
        },
        {
          selector: "node:selected",
          style: {
            "border-color": "#22d3ee",
            "border-width": 4,
            color: "#f8fafc",
            "font-weight": 700,
          },
        },
        {
          selector: "edge",
          style: {
            width: 1.2,
            "line-color": "rgba(100, 116, 139, 0.36)",
            "target-arrow-color": "rgba(100, 116, 139, 0.48)",
            "target-arrow-shape": "triangle",
            "arrow-scale": 0.72,
            "curve-style": "bezier",
            opacity: 0.65,
          },
        },
        {
          selector: "edge[?is_suspicious]",
          style: {
            width: 2.0,
            "line-color": "rgba(249, 115, 22, 0.78)",
            "target-arrow-color": "rgba(249, 115, 22, 0.90)",
            "line-style": "dashed",
            opacity: 0.92,
          },
        },
        {
          selector: "edge[?isPathLit]",
          style: {
            width: 3.1,
            "line-color": "#ef4444",
            "target-arrow-color": "#ef4444",
            "line-style": "solid",
            opacity: 1,
            "z-index": 20,
          },
        },
        {
          selector: "edge[?dimmed]",
          style: { opacity: 0.08 },
        },
      ],
      layout: {
        name: layoutName,
        animate: false,
        fit: true,
        padding: 36,
        ...(layoutName === "cose"
          ? { nodeRepulsion: 7500, idealEdgeLength: 85, gravity: 0.45, numIter: 320 }
          : {}),
      },
    });

    cy.on("tap", "node", (evt) => {
      const node = evt.target;
      const nd = node.data();
      setSelectedNode(nd);
      const nbrs = [];
      node.connectedEdges().forEach((edge) => {
        const ed = edge.data();
        const isOut = ed.source === nd.id;
        const other = isOut ? edge.target().data() : edge.source().data();
        nbrs.push({
          direction: isOut ? "→" : "←",
          relationship: ed.relationship_type,
          otherLabel: other.label,
          otherType: other.entity_type,
          frequency: ed.frequency,
          is_new: ed.is_new,
          is_suspicious: ed.is_suspicious,
          is_attack_path: ed.is_attack_path,
        });
      });
      nbrs.sort((a, b) => Number(b.is_suspicious) - Number(a.is_suspicious));
      setSelectedNeighbors(nbrs);
    });

    cy.on("tap", (evt) => {
      if (evt.target === cy) {
        setSelectedNode(null);
        setSelectedNeighbors([]);
      }
    });

    cyRef.current = cy;
    return () => {
      if (cyRef.current) {
        cyRef.current.destroy();
        cyRef.current = null;
      }
    };
  }, [graphData, layoutName, highlightAttackPaths, focusAlert]);

  const toggleType = (key) => {
    setActiveTypes((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  return html`<div style=${{ display: "flex", flexDirection: "column", gap: "14px" }}>
    ${focusAlert ? html`<div class="cg-notice" style=${{ justifyContent: "space-between", flexWrap: "wrap" }}>
      <div style=${{ display: "flex", alignItems: "center", gap: "8px" }}>
        <${Icon} name="crosshair" size=${15} color="#22d3ee" />
        <span>Highlighting attack path for <strong class="font-mono">${focusAlert.alert_id}</strong> — ${focusAlert.title}</span>
      </div>
      <div style=${{ display: "flex", gap: "8px" }}>
        <button class="cg-btn cg-btn-sm" onClick=${() => onOpenAlert(focusAlert.alert_id)}>Back to Alert</button>
        <button class="cg-btn cg-btn-sm" onClick=${onClearFocus}>Clear Highlight</button>
      </div>
    </div>` : null}

    <div class="cg-card" style=${{ padding: "14px 16px" }}>
      <div style=${{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: "12px" }}>
        <div style=${{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "7px" }}>
          <span style=${{ fontSize: "11.5px", color: "#64748b", marginRight: "4px", fontWeight: 600 }}>FILTER:</span>
          ${TYPE_META.map(
            (t) => html`<button
              key=${t.key}
              class="cg-pill ${activeTypes[t.key] ? "active" : ""}"
              onClick=${() => toggleType(t.key)}
            >
              <span class="dot" style=${{ background: t.color, opacity: activeTypes[t.key] ? 1 : 0.3 }} />
              ${t.label}
            </button>`
          )}
        </div>

        <div style=${{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "8px" }}>
          <button
            class="cg-pill ${suspiciousOnly ? "active" : ""}"
            onClick=${() => setSuspiciousOnly((v) => !v)}
          >
            <${Icon} name="alert-triangle" size=${13} color=${suspiciousOnly ? "#f97316" : "#94a3b8"} />
            Suspicious Edges Only
          </button>
          <button
            class="cg-pill ${highlightAttackPaths ? "active" : ""}"
            onClick=${() => setHighlightAttackPaths((v) => !v)}
          >
            <${Icon} name="git-branch" size=${13} color=${highlightAttackPaths ? "#ef4444" : "#94a3b8"} />
            Attack Paths
          </button>
          <select class="cg-select" value=${layoutName} onChange=${(e) => setLayoutName(e.target.value)}>
            <option value="cose">Force Layout (CoSE)</option>
            <option value="concentric">Concentric</option>
            <option value="breadthfirst">Hierarchical</option>
            <option value="circle">Circle</option>
            <option value="grid">Grid</option>
          </select>
          <button class="cg-btn cg-btn-sm" title="Zoom In" onClick=${() => cyRef.current && cyRef.current.zoom(cyRef.current.zoom() * 1.25)}>
            <${Icon} name="zoom-in" size=${14} />
          </button>
          <button class="cg-btn cg-btn-sm" title="Zoom Out" onClick=${() => cyRef.current && cyRef.current.zoom(cyRef.current.zoom() * 0.8)}>
            <${Icon} name="zoom-out" size=${14} />
          </button>
          <button class="cg-btn cg-btn-sm" title="Fit Graph" onClick=${() => cyRef.current && cyRef.current.fit(undefined, 36)}>
            <${Icon} name="maximize-2" size=${14} /> Fit
          </button>
        </div>
      </div>
    </div>

    ${error ? html`<div class="cg-notice cg-notice-err"><${Icon} name="x-circle" size=${16} /> ${error}</div>` : null}

    <div class="cg-graph-layout">
      <div class="cg-card" style=${{ padding: "12px", position: "relative" }}>
        ${loading ? html`<div style=${{ position: "absolute", inset: 0, display: "flex", alignItems: "center", justifyContent: "center", background: "rgba(6,11,22,0.7)", zIndex: 10, borderRadius: "12px" }}>
          <${Icon} name="loader-2" size=${22} color="#22d3ee" className="spin" />
        </div>` : null}
        <div ref=${containerRef} class="cg-cy-container" />
        <div style=${{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", marginTop: "10px", padding: "0 4px", gap: "10px", fontSize: "11.5px", color: "#94a3b8" }}>
          <div style=${{ display: "flex", flexWrap: "wrap", gap: "14px", alignItems: "center" }}>
            <span style=${{ display: "inline-flex", alignItems: "center", gap: "5px" }}>
              <span style=${{ width: "18px", height: "2px", background: "rgba(100,116,139,0.6)" }} /> Normal edge
            </span>
            <span style=${{ display: "inline-flex", alignItems: "center", gap: "5px" }}>
              <span style=${{ width: "18px", height: "0", borderTop: "2px dashed #f97316" }} /> New / Suspicious edge
            </span>
            <span style=${{ display: "inline-flex", alignItems: "center", gap: "5px" }}>
              <span style=${{ width: "18px", height: "3px", background: "#ef4444" }} /> Possible attack path
            </span>
          </div>
          ${graphData ? html`<div class="font-mono" style=${{ color: "#64748b" }}>
            Showing ${graphData.displayed_node_count} of ${graphData.total_operational_nodes} operational entities${graphData.stats.node_type_counts && graphData.stats.node_type_counts.employee ? ` (+${graphData.stats.node_type_counts.employee} employee identities)` : ""} · ${graphData.edges.length} edges · ${graphData.stats.communities_detected} communities
          </div>` : null}
        </div>
      </div>

      <div class="cg-card" style=${{ display: "flex", flexDirection: "column", gap: "12px", maxHeight: "640px", overflowY: "auto" }}>
        <h3 class="cg-card-title" style=${{ marginBottom: 0 }}>
          <${Icon} name="info" size=${15} color="#22d3ee" /> Entity Inspector
        </h3>
        ${!selectedNode
          ? html`<div style=${{ color: "#64748b", fontSize: "12.5px", lineHeight: 1.55, paddingTop: "8px" }}>
              Click any node in the interactive graph to inspect its entity metadata, centrality metrics, risk score, and connected relationships.
              <div style=${{ marginTop: "16px", padding: "12px", borderRadius: "10px", background: "rgba(15,23,42,0.7)", border: "1px solid rgba(148,163,184,0.12)" }}>
                <div style=${{ fontWeight: 600, color: "#cbd5e1", marginBottom: "8px", fontSize: "12px" }}>Graph Topology Summary</div>
                ${graphData ? html`<div style=${{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px", fontSize: "12px" }}>
                  <div><div style=${{ color: "#64748b" }}>Total Nodes</div><div class="font-mono" style=${{ color: "#e2e8f0", fontWeight: 700 }}>${graphData.stats.total_nodes}</div></div>
                  <div><div style=${{ color: "#64748b" }}>Total Edges</div><div class="font-mono" style=${{ color: "#e2e8f0", fontWeight: 700 }}>${graphData.stats.total_edges}</div></div>
                  <div><div style=${{ color: "#64748b" }}>Components</div><div class="font-mono" style=${{ color: "#e2e8f0", fontWeight: 700 }}>${graphData.stats.connected_components}</div></div>
                  <div><div style=${{ color: "#64748b" }}>New Relations</div><div class="font-mono" style=${{ color: "#f97316", fontWeight: 700 }}>${graphData.stats.new_relationships_count}</div></div>
                </div>` : null}
              </div>
            </div>`
          : html`<div style=${{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <div style=${{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px", paddingBottom: "10px", borderBottom: "1px solid rgba(148,163,184,0.12)" }}>
                <div>
                  <div class="font-mono" style=${{ fontSize: "15px", fontWeight: 700, color: "#f8fafc" }}>${selectedNode.label}</div>
                  <div style=${{ fontSize: "11.5px", color: "#94a3b8", textTransform: "uppercase", letterSpacing: "0.05em" }}>
                    ${selectedNode.entity_type} ${selectedNode.is_sensitive ? "· SENSITIVE" : ""}
                  </div>
                </div>
                ${selectedNode.entity_type === "account"
                  ? html`<${RiskBadge} category=${selectedNode.risk_category} score=${selectedNode.risk_score} />`
                  : (selectedNode.is_flagged ? html`<span class="cg-badge badge-critical">Flagged</span>` : html`<span class="cg-badge badge-slate">Normal</span>`)}
              </div>

              <div style=${{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px", fontSize: "12px" }}>
                <div style=${{ padding: "8px", borderRadius: "8px", background: "rgba(6,11,22,0.6)" }}>
                  <div style=${{ color: "#64748b", fontSize: "10.5px" }}>DEGREE CENTR.</div>
                  <div class="font-mono" style=${{ fontWeight: 700 }}>${selectedNode.degree_centrality}</div>
                </div>
                <div style=${{ padding: "8px", borderRadius: "8px", background: "rgba(6,11,22,0.6)" }}>
                  <div style=${{ color: "#64748b", fontSize: "10.5px" }}>BETWEENNESS</div>
                  <div class="font-mono" style=${{ fontWeight: 700 }}>${selectedNode.betweenness_centrality}</div>
                </div>
                <div style=${{ padding: "8px", borderRadius: "8px", background: "rgba(6,11,22,0.6)" }}>
                  <div style=${{ color: "#64748b", fontSize: "10.5px" }}>COMMUNITY ID</div>
                  <div class="font-mono" style=${{ fontWeight: 700 }}>#${selectedNode.community_id}</div>
                </div>
                <div style=${{ padding: "8px", borderRadius: "8px", background: "rgba(6,11,22,0.6)" }}>
                  <div style=${{ color: "#64748b", fontSize: "10.5px" }}>EVENTS</div>
                  <div class="font-mono" style=${{ fontWeight: 700 }}>${(selectedNode.activity_stats && selectedNode.activity_stats.event_count) || 0}</div>
                </div>
              </div>

              ${selectedNode.metadata && Object.keys(selectedNode.metadata).length > 0 ? html`<div>
                <div style=${{ fontSize: "11px", color: "#64748b", textTransform: "uppercase", fontWeight: 600, marginBottom: "6px" }}>Metadata</div>
                <div style=${{ display: "flex", flexDirection: "column", gap: "4px", fontSize: "12px" }}>
                  ${Object.entries(selectedNode.metadata).map(([k, v]) =>
                    v !== null && v !== "" ? html`<div key=${k} style=${{ display: "flex", justifyContent: "space-between", gap: "8px" }}>
                      <span style=${{ color: "#94a3b8" }}>${k}</span>
                      <span class="font-mono" style=${{ color: "#e2e8f0" }}>${String(v)}</span>
                    </div>` : null
                  )}
                </div>
              </div>` : null}

              <div>
                <div style=${{ fontSize: "11px", color: "#64748b", textTransform: "uppercase", fontWeight: 600, marginBottom: "6px" }}>
                  Connected Entities (${selectedNeighbors.length})
                </div>
                <div style=${{ display: "flex", flexDirection: "column", gap: "6px", maxHeight: "230px", overflowY: "auto" }}>
                  ${selectedNeighbors.slice(0, 20).map((nb, i) => html`<div
                    key=${i}
                    style=${{
                      padding: "7px 9px",
                      borderRadius: "8px",
                      fontSize: "11.5px",
                      background: nb.is_attack_path ? "rgba(239,68,68,0.12)" : (nb.is_suspicious ? "rgba(249,115,22,0.09)" : "rgba(15,23,42,0.7)"),
                      border: `1px solid ${nb.is_attack_path ? "rgba(239,68,68,0.35)" : (nb.is_suspicious ? "rgba(249,115,22,0.28)" : "rgba(148,163,184,0.1)")}`,
                    }}
                  >
                    <div style=${{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "6px" }}>
                      <span class="font-mono" style=${{ color: "#e2e8f0", fontWeight: 600 }}>${nb.direction} ${nb.otherLabel}</span>
                      ${nb.is_new ? html`<span class="cg-badge badge-high" style=${{ fontSize: "9.5px", padding: "1px 6px" }}>NEW</span>` : null}
                    </div>
                    <div style=${{ color: "#94a3b8", fontSize: "10.5px", marginTop: "2px" }}>
                      ${nb.relationship} · ${nb.otherType} · freq ${nb.frequency}
                    </div>
                  </div>`)}
                </div>
              </div>
            </div>`}
      </div>
    </div>
  </div>`;
}
