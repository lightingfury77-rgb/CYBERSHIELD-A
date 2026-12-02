// Shared REST API client, RBAC context, and UI helpers

export const appContext = {
  role: localStorage.getItem("cybershield_role") || "ANALYST",
  actor: localStorage.getItem("cybershield_actor") || "SOC-Analyst",
  environment: localStorage.getItem("cybershield_env") || "Simulation / Local Prototype",
};

export function escapeHtml(str) {
  return String(str ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[c]));
}

export function toast(message, type = "info") {
  const stack = document.getElementById("toast-stack");
  if (!stack) return;
  const el = document.createElement("div");
  el.className = `toast ${type === "error" ? "error" : ""}`;
  el.textContent = message;
  stack.appendChild(el);
  setTimeout(() => el.remove(), 3600);
}

export async function api(path, options = {}) {
  const headers = {
    ...(options.headers || {}),
    "X-CyberShield-Role": appContext.role,
    "X-CyberShield-Actor": appContext.actor,
  };
  if (options.body && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  const res = await fetch(path, { ...options, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || data.detail || `HTTP ${res.status}`);
  }
  return data;
}

export function sevBadge(sev) {
  const s = String(sev || "INFO").toUpperCase();
  return `<span class="badge sev-${escapeHtml(s)}">${escapeHtml(s)}</span>`;
}

export function simBadge(isSim) {
  return isSim ? `<span class="badge tag-sim">SIMULATED</span>` : "";
}

export function formatTime(iso) {
  if (!iso) return "—";
  return String(iso).replace("T", " ").replace("+00:00", " UTC").slice(0, 23);
}

export function showModal(html) {
  const bd = document.getElementById("modal-backdrop");
  const card = document.getElementById("modal-card");
  if (!bd || !card) return;
  card.innerHTML = html;
  bd.classList.remove("hidden");
}

export function closeModal() {
  const bd = document.getElementById("modal-backdrop");
  if (bd) bd.classList.add("hidden");
}

export function loadingHtml(text = "Loading telemetry...") {
  return `<div class="loading-panel"><div class="spinner"></div><p>${escapeHtml(text)}</p></div>`;
}

export function errorHtml(err) {
  const msg = err instanceof Error ? err.message : String(err);
  return `<div class="empty-state" style="border-color:rgba(255,77,94,0.45);color:#ff808c;"><strong>Error:</strong> ${escapeHtml(msg)}</div>`;
}

export function emptyHtml(title, sub = "") {
  return `<div class="empty-state"><strong style="color:var(--text);">${escapeHtml(title)}</strong>${sub ? `<p style="margin:6px 0 0;font-size:12px;">${escapeHtml(sub)}</p>` : ""}</div>`;
}

export function downloadTextFile(filename, content, mime = "text/markdown") {
  const blob = new Blob([content], { type: mime });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}
