// Responsive Chart.js visualization components themed for CyberGraph.
import { React, html } from "../utils.js";

const BASE_GRID = "rgba(148, 163, 184, 0.10)";
const BASE_TICK = "#94a3b8";

function BaseChart({ type, data, options, height = 240 }) {
  const canvasRef = React.useRef(null);
  const chartRef = React.useRef(null);

  React.useEffect(() => {
    if (!canvasRef.current || !window.Chart) return;
    if (chartRef.current) {
      chartRef.current.destroy();
    }
    chartRef.current = new window.Chart(canvasRef.current.getContext("2d"), {
      type,
      data,
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 350 },
        plugins: {
          legend: {
            labels: {
              color: "#cbd5e1",
              boxWidth: 11,
              boxHeight: 11,
              font: { size: 11.5 },
            },
          },
          tooltip: {
            backgroundColor: "rgba(11, 18, 34, 0.96)",
            borderColor: "rgba(34, 211, 238, 0.35)",
            borderWidth: 1,
            titleColor: "#f1f5f9",
            bodyColor: "#cbd5e1",
            padding: 10,
            cornerRadius: 8,
          },
        },
        ...options,
      },
    });
    return () => {
      if (chartRef.current) {
        chartRef.current.destroy();
        chartRef.current = null;
      }
    };
  }, [type, JSON.stringify(data), JSON.stringify(options)]);

  return html`<div style=${{ position: "relative", height: `${height}px`, width: "100%" }}>
    <canvas ref=${canvasRef} />
  </div>`;
}

export function BarDistChart({ bins, label = "Accounts", color = "#22d3ee", height = 230 }) {
  const data = {
    labels: (bins || []).map((b) => b.range),
    datasets: [
      {
        label,
        data: (bins || []).map((b) => b.count),
        backgroundColor: (bins || []).map((_, idx) => {
          if (color === "risk") {
            return ["#10b981cc", "#22d3eecc", "#f59e0bcc", "#f97316cc", "#ef4444cc"][idx] || "#3b82f6cc";
          }
          return color;
        }),
        borderRadius: 7,
        borderWidth: 0,
        maxBarThickness: 46,
      },
    ],
  };
  const options = {
    plugins: { legend: { display: false } },
    scales: {
      x: { grid: { display: false }, ticks: { color: BASE_TICK, font: { size: 11.5 } } },
      y: { beginAtZero: true, grid: { color: BASE_GRID }, ticks: { color: BASE_TICK, precision: 0 } },
    },
  };
  return html`<${BaseChart} type="bar" data=${data} options=${options} height=${height} />`;
}

export function RiskDoughnutChart({ counts, height = 225 }) {
  const c = counts || { Low: 0, Medium: 0, High: 0, Critical: 0 };
  const data = {
    labels: ["Low", "Medium", "High", "Critical"],
    datasets: [
      {
        data: [c.Low || 0, c.Medium || 0, c.High || 0, c.Critical || 0],
        backgroundColor: ["#10b981d9", "#f59e0bd9", "#f97316d9", "#ef4444e6"],
        borderColor: "#0b1222",
        borderWidth: 3,
        hoverOffset: 6,
      },
    ],
  };
  const options = {
    cutout: "66%",
    plugins: {
      legend: { position: "bottom", labels: { color: "#cbd5e1", padding: 14, boxWidth: 10 } },
    },
  };
  return html`<${BaseChart} type="doughnut" data=${data} options=${options} height=${height} />`;
}

export function ActivityTimelineChart({ series, height = 250 }) {
  const pts = series || [];
  const data = {
    labels: pts.map((p) => p.bucket),
    datasets: [
      {
        label: "Total Events",
        data: pts.map((p) => p.total_events),
        borderColor: "#3b82f6",
        backgroundColor: "rgba(59, 130, 246, 0.14)",
        fill: true,
        tension: 0.35,
        pointRadius: 2,
      },
      {
        label: "Off-Hours Events",
        data: pts.map((p) => p.off_hours_events),
        borderColor: "#8b5cf6",
        backgroundColor: "rgba(139, 92, 246, 0.10)",
        fill: true,
        tension: 0.35,
        pointRadius: 2,
      },
      {
        label: "Failed Logins",
        data: pts.map((p) => p.failed_logins),
        borderColor: "#ef4444",
        backgroundColor: "transparent",
        tension: 0.3,
        pointRadius: 2.5,
      },
    ],
  };
  const options = {
    interaction: { mode: "index", intersect: false },
    scales: {
      x: { grid: { display: false }, ticks: { color: BASE_TICK, maxTicksLimit: 9, font: { size: 10.5 } } },
      y: { beginAtZero: true, grid: { color: BASE_GRID }, ticks: { color: BASE_TICK, precision: 0 } },
    },
  };
  return html`<${BaseChart} type="line" data=${data} options=${options} height=${height} />`;
}

export function ServerAccessChart({ servers, height = 250 }) {
  const rows = (servers || []).slice(0, 12);
  const data = {
    labels: rows.map((s) => s.server_id),
    datasets: [
      {
        label: "Total Accesses",
        data: rows.map((s) => s.access_count),
        backgroundColor: "rgba(59, 130, 246, 0.78)",
        borderRadius: 5,
      },
      {
        label: "Off-Hours",
        data: rows.map((s) => s.off_hours_count),
        backgroundColor: "rgba(139, 92, 246, 0.85)",
        borderRadius: 5,
      },
      {
        label: "Failed Logins",
        data: rows.map((s) => s.failed_logins),
        backgroundColor: "rgba(239, 68, 68, 0.85)",
        borderRadius: 5,
      },
    ],
  };
  const options = {
    scales: {
      x: { grid: { display: false }, ticks: { color: BASE_TICK, font: { size: 11 } } },
      y: { beginAtZero: true, grid: { color: BASE_GRID }, ticks: { color: BASE_TICK } },
    },
  };
  return html`<${BaseChart} type="bar" data=${data} options=${options} height=${height} />`;
}

export function ModelComparisonChart({ models, height = 260 }) {
  const list = models || [];
  const data = {
    labels: list.map((m) => m.name.replace(" (Graph + ML + Temporal)", "")),
    datasets: [
      {
        label: "Precision",
        data: list.map((m) => +(m.precision * 100).toFixed(1)),
        backgroundColor: "rgba(34, 211, 238, 0.82)",
        borderRadius: 6,
      },
      {
        label: "Recall",
        data: list.map((m) => +(m.recall * 100).toFixed(1)),
        backgroundColor: "rgba(59, 130, 246, 0.85)",
        borderRadius: 6,
      },
      {
        label: "F1 Score",
        data: list.map((m) => +(m.f1_score * 100).toFixed(1)),
        backgroundColor: "rgba(139, 92, 246, 0.88)",
        borderRadius: 6,
      },
      {
        label: "False Positive Rate",
        data: list.map((m) => +(m.false_positive_rate * 100).toFixed(1)),
        backgroundColor: "rgba(239, 68, 68, 0.78)",
        borderRadius: 6,
      },
    ],
  };
  const options = {
    scales: {
      x: { grid: { display: false }, ticks: { color: "#e2e8f0", font: { size: 11.5 } } },
      y: {
        beginAtZero: true,
        max: 100,
        grid: { color: BASE_GRID },
        ticks: { color: BASE_TICK, callback: (v) => `${v}%` },
      },
    },
  };
  return html`<${BaseChart} type="bar" data=${data} options=${options} height=${height} />`;
}

export function ScoreBreakdownBars({ breakdown }) {
  if (!breakdown) return null;
  const rows = [
    { label: "Behavioural ML (A)", val: breakdown.behavioral, color: "linear-gradient(90deg, #3b82f6, #22d3ee)" },
    { label: "Graph Anomaly (G)", val: breakdown.graph, color: "linear-gradient(90deg, #8b5cf6, #a78bfa)" },
    { label: "Temporal Anomaly (T)", val: breakdown.temporal, color: "linear-gradient(90deg, #f97316, #fbbf24)" },
  ];
  return html`<div style=${{ display: "flex", flexDirection: "column", gap: "11px" }}>
    ${rows.map(
      (r) => html`<div key=${r.label}>
        <div style=${{ display: "flex", justifyContent: "space-between", fontSize: "12px", marginBottom: "5px" }}>
          <span style=${{ color: "#cbd5e1" }}>${r.label}</span>
          <span class="font-mono" style=${{ fontWeight: 700, color: "#f8fafc" }}>${Number(r.val || 0).toFixed(1)} / 100</span>
        </div>
        <div class="cg-bar-track">
          <div class="cg-bar-fill" style=${{ width: `${Math.min(100, Math.max(0, r.val || 0))}%`, background: r.color }} />
        </div>
      </div>`
    )}
    ${breakdown.formula ? html`<div class="font-mono" style=${{ fontSize: "11px", color: "#64748b", marginTop: "2px" }}>Formula: ${breakdown.formula}</div>` : null}
  </div>`;
}
