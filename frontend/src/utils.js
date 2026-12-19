// Shared React + HTM bindings, Lucide icon wrapper, API client, and UI helpers.
const React = window.React;
const ReactDOM = window.ReactDOM;
export const html = window.htm.bind(React.createElement);
export { React, ReactDOM };

export const ENTITY_COLORS = {
  account: "#3b82f6",   // Blue: Accounts
  device: "#22d3ee",    // Cyan: Devices
  server: "#8b5cf6",    // Purple: Servers
  ip: "#f97316",        // Orange: IP addresses
  database: "#ef4444",  // Red: Sensitive resources / databases
  employee: "#64748b",
  flagged: "#ef4444",
};

export const CATEGORY_STYLES = {
  Critical: { cls: "badge-critical", color: "#ef4444", bar: "linear-gradient(90deg, #ef4444, #f97316)" },
  High: { cls: "badge-high", color: "#f97316", bar: "linear-gradient(90deg, #f97316, #f59e0b)" },
  Medium: { cls: "badge-medium", color: "#f59e0b", bar: "linear-gradient(90deg, #f59e0b, #eab308)" },
  Low: { cls: "badge-low", color: "#10b981", bar: "linear-gradient(90deg, #10b981, #22d3ee)" },
};

export function Icon({ name, size = 16, color = "currentColor", className = "", style = {} }) {
  const ref = React.useRef(null);
  React.useEffect(() => {
    const el = ref.current;
    if (!el || !window.lucide || !window.lucide.icons) return;
    const iconKey = name
      .split("-")
      .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
      .join("");
    const def = window.lucide.icons[iconKey] || window.lucide.icons[name];
    if (!def) {
      el.innerHTML = "";
      return;
    }
    try {
      const svgEl = window.lucide.createElement(def);
      svgEl.setAttribute("width", String(size));
      svgEl.setAttribute("height", String(size));
      svgEl.setAttribute("stroke", color);
      svgEl.setAttribute("stroke-width", "1.9");
      if (className) svgEl.setAttribute("class", className);
      el.innerHTML = "";
      el.appendChild(svgEl);
    } catch (_) {
      el.innerHTML = "";
    }
  }, [name, size, color, className]);

  return html`<span
    ref=${ref}
    style=${{ display: "inline-flex", alignItems: "center", justifyContent: "center", lineHeight: 0, flexShrink: 0, ...style }}
  />`;
}

export function RiskBadge({ category, score }) {
  const meta = CATEGORY_STYLES[category] || CATEGORY_STYLES.Low;
  return html`<span class="cg-badge ${meta.cls}">
    ${score !== undefined && score !== null ? html`<span class="font-mono">${Number(score).toFixed(1)}</span>` : null}
    <span>${category}</span>
  </span>`;
}

export function fmtTime(iso) {
  if (!iso) return "—";
  try {
    const d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
  } catch {
    return iso;
  }
}

export function fmtShortTime(iso) {
  if (!iso) return "—";
  try {
    const d = new Date(iso);
    return d.toISOString().slice(5, 16).replace("T", " ");
  } catch {
    return iso;
  }
}

export async function apiFetch(url, options = {}) {
  const res = await fetch(url, options);
  const contentType = res.headers.get("content-type") || "";
  const data = contentType.includes("application/json") ? await res.json() : await res.text();
  if (!res.ok) {
    const msg = (data && (data.detail || data.error)) || `Request failed (${res.status})`;
    const err = new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
    err.details = data && data.details;
    err.status = res.status;
    throw err;
  }
  return data;
}
