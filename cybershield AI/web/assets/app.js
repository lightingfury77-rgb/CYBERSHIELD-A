import { api, appContext, closeModal, escapeHtml, formatTime, sevBadge, toast } from "./api.js";
import { icon } from "./icons.js";
import {
  renderAgentCommandCenter,
  renderLiveThreatMonitor,
  renderOverview,
  renderSocDashboard,
} from "./views/core_views.js";
import {
  renderCopilot,
  renderNetworkIntel,
  renderPhishingAnalysis,
  renderThreatIntel,
  renderVulnerabilities,
} from "./views/intel_views.js";
import {
  renderAnalytics,
  renderApprovals,
  renderAuditLogs,
  renderIncidents,
  renderInvestigations,
  renderMitreExplorer,
  renderReports,
  renderSettings,
} from "./views/ops_views.js";

const NAV_GROUPS = [
  {
    title: "Command & Telemetry",
    items: [
      { id: "overview", label: "Overview", icon: "layout" },
      { id: "soc", label: "Security Operations Center", icon: "barChart" },
      { id: "monitor", label: "Live Threat Monitor", icon: "radar" },
      { id: "agents", label: "AI Agent Command Center", icon: "cpu" },
      { id: "copilot", label: "AI Intelligence Copilot", icon: "sparkles" },
    ],
  },
  {
    title: "Response & Intelligence",
    items: [
      { id: "incidents", label: "Incident Management", icon: "alertTriangle", badgeKey: "incidents" },
      { id: "threat-intel", label: "Threat Intelligence", icon: "globe" },
      { id: "network", label: "Network Intelligence", icon: "network" },
      { id: "vulnerabilities", label: "Vulnerability Management", icon: "bug" },
      { id: "phishing", label: "Phishing Analysis", icon: "mail" },
    ],
  },
  {
    title: "Governance & Analytics",
    items: [
      { id: "analytics", label: "Security Analytics", icon: "activity" },
      { id: "mitre", label: "MITRE ATT&CK Explorer", icon: "target" },
      { id: "investigations", label: "Investigation Workspace", icon: "microscope" },
      { id: "approvals", label: "Human Approval Center", icon: "checkShield", badgeKey: "approvals" },
      { id: "reports", label: "Reports & Compliance", icon: "fileText" },
      { id: "audit", label: "Audit Logs", icon: "clipboard" },
      { id: "settings", label: "Settings", icon: "settings" },
    ],
  },
];

const ROUTE_HANDLERS = {
  overview: renderOverview,
  soc: renderSocDashboard,
  monitor: renderLiveThreatMonitor,
  agents: renderAgentCommandCenter,
  copilot: renderCopilot,
  incidents: renderIncidents,
  "threat-intel": renderThreatIntel,
  network: renderNetworkIntel,
  vulnerabilities: renderVulnerabilities,
  phishing: renderPhishingAnalysis,
  analytics: renderAnalytics,
  mitre: renderMitreExplorer,
  investigations: renderInvestigations,
  approvals: renderApprovals,
  reports: renderReports,
  audit: renderAuditLogs,
  settings: renderSettings,
};

let activeCleanup = null;
let currentRoute = "overview";
let badgeCounts = { incidents: 0, approvals: 0 };

function parseHash() {
  const raw = window.location.hash.replace(/^#\/?/, "");
  const [route, id] = raw.split("/");
  return { route: ROUTE_HANDLERS[route] ? route : "overview", params: id ? { id } : {} };
}

export function navigate(route, params = {}) {
  const suffix = params.id ? `/${encodeURIComponent(params.id)}` : "";
  const nextHash = `#/${route}${suffix}`;
  if (window.location.hash === nextHash) {
    renderCurrentRoute(route, params);
  } else {
    window.location.hash = nextHash;
  }
  document.getElementById("app-shell")?.classList.remove("mobile-open");
}

function renderSidebar() {
  const nav = document.getElementById("sidebar-nav");
  if (!nav) return;
  nav.innerHTML = NAV_GROUPS.map((g) => `
    <div class="nav-group-title">${escapeHtml(g.title)}</div>
    ${g.items.map((item) => {
      const count = item.badgeKey ? badgeCounts[item.badgeKey] || 0 : 0;
      const badgeCls = item.badgeKey === "approvals" && count > 0 ? "warn" : "";
      return `
        <a class="nav-item ${currentRoute === item.id ? "active" : ""}" href="#/${item.id}" data-route="${item.id}" title="${escapeHtml(item.label)}">
          <span class="nav-icon">${icon(item.icon, 16)}</span>
          <span class="nav-label">${escapeHtml(item.label)}</span>
          ${count > 0 ? `<span class="nav-badge ${badgeCls}">${count}</span>` : ""}
        </a>
      `;
    }).join("")}
  `).join("");
}

async function renderCurrentRoute(routeOverride, paramsOverride) {
  const parsed = parseHash();
  const route = routeOverride || parsed.route;
  const params = paramsOverride || parsed.params;
  currentRoute = route;
  renderSidebar();

  if (typeof activeCleanup === "function") {
    try { activeCleanup(); } catch { /* ignore */ }
    activeCleanup = null;
  }

  const root = document.getElementById("app-view");
  const handler = ROUTE_HANDLERS[route] || renderOverview;
  const cleanup = await handler(root, navigate, params);
  if (typeof cleanup === "function") activeCleanup = cleanup;
  refreshChrome();
}

async function refreshChrome() {
  try {
    const [health, metrics, ntf] = await Promise.all([
      api("/api/health"),
      api("/api/metrics"),
      api("/api/notifications"),
    ]);
    document.getElementById("health-dot").className = "status-dot";
    document.getElementById("health-label").textContent = `${health.orchestrator_engine} · ${health.gemini_mode}`;
    document.getElementById("sidebar-engine").textContent = health.orchestrator_engine;
    document.getElementById("sidebar-ai-mode").textContent = `Reasoning: ${health.gemini_mode}`;

    badgeCounts = {
      incidents: metrics.total_incidents || 0,
      approvals: metrics.pending_approvals || 0,
    };
    renderSidebar();

    const badge = document.getElementById("notif-badge");
    const unread = ntf.unread_count || 0;
    if (badge) {
      badge.textContent = String(unread);
      badge.classList.toggle("hidden", unread === 0);
    }
    const drawer = document.getElementById("notif-drawer");
    if (drawer) {
      const items = ntf.notifications || [];
      drawer.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;padding:12px 14px;border-bottom:1px solid var(--border);">
          <strong>Notifications (${unread} unread)</strong>
          <button class="btn btn-sm" id="ntf-read-all">Mark all read</button>
        </div>
        <div style="overflow-y:auto;max-height:360px;">
          ${items.length ? items.slice(0, 20).map((n) => `
            <div class="ntf-row" data-nid="${escapeHtml(n.notification_id)}" data-inc="${escapeHtml(n.incident_id || "")}"
                 style="padding:10px 14px;border-bottom:1px solid var(--border);cursor:pointer;background:${n.read ? "transparent" : "rgba(0,213,255,0.06)"};">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
                ${sevBadge(n.severity)}
                <span style="font-size:10px;color:var(--muted);">${escapeHtml(formatTime(n.created_at))}</span>
              </div>
              <div style="font-weight:600;font-size:12px;margin-top:4px;">${escapeHtml(n.title)}</div>
              <div style="font-size:11px;color:var(--muted);">${escapeHtml(n.message)}</div>
            </div>
          `).join("") : `<div style="padding:20px;text-align:center;color:var(--muted);font-size:12px;">All clear — no notifications.</div>`}
        </div>
      `;
      drawer.querySelector("#ntf-read-all")?.addEventListener("click", async (e) => {
        e.stopPropagation();
        await api("/api/notifications/read-all", { method: "POST", body: JSON.stringify({}) });
        refreshChrome();
      });
      drawer.querySelectorAll(".ntf-row").forEach((el) => {
        el.addEventListener("click", async () => {
          const nid = el.getAttribute("data-nid");
          const inc = el.getAttribute("data-inc");
          await api(`/api/notifications/${nid}/read`, { method: "POST", body: JSON.stringify({}) });
          drawer.classList.add("hidden");
          if (inc) navigate("incidents", { id: inc });
          refreshChrome();
        });
      });
    }
  } catch (err) {
    document.getElementById("health-dot").className = "status-dot err";
    document.getElementById("health-label").textContent = "API Offline";
  }
}

function initChrome() {
  if (window.location.protocol === "file:") {
    document.getElementById("file-warning")?.classList.remove("hidden");
    return;
  }

  document.getElementById("brand-logo").innerHTML = icon("shield", 20);
  document.getElementById("collapse-btn").innerHTML = icon("panelLeft", 16);
  document.getElementById("mobile-menu-btn").innerHTML = icon("menu", 17);
  document.getElementById("search-icon").innerHTML = icon("search", 15);
  document.getElementById("notif-icon").innerHTML = icon("bell", 16);

  document.getElementById("collapse-btn")?.addEventListener("click", () => {
    document.getElementById("app-shell")?.classList.toggle("sidebar-collapsed");
  });
  document.getElementById("mobile-menu-btn")?.addEventListener("click", () => {
    document.getElementById("app-shell")?.classList.toggle("mobile-open");
  });
  document.getElementById("sidebar-backdrop")?.addEventListener("click", () => {
    document.getElementById("app-shell")?.classList.remove("mobile-open");
  });

  // Role & Environment selectors
  const roleSel = document.getElementById("role-selector");
  const envSel = document.getElementById("env-selector");
  if (roleSel) {
    roleSel.value = appContext.role;
    document.getElementById("user-role-label").textContent = appContext.role;
    roleSel.addEventListener("change", (e) => {
      appContext.role = e.target.value;
      localStorage.setItem("cybershield_role", appContext.role);
      document.getElementById("user-role-label").textContent = appContext.role;
      toast(`Active RBAC role switched to ${appContext.role}`);
    });
  }
  if (envSel) {
    envSel.value = appContext.environment;
    envSel.addEventListener("change", (e) => {
      appContext.environment = e.target.value;
      localStorage.setItem("cybershield_env", appContext.environment);
      toast(`Environment set to ${appContext.environment}`);
    });
  }

  // Notification popover toggle
  const ntfBtn = document.getElementById("notif-btn");
  const ntfDrawer = document.getElementById("notif-drawer");
  ntfBtn?.addEventListener("click", (e) => {
    e.stopPropagation();
    ntfDrawer?.classList.toggle("hidden");
  });
  document.addEventListener("click", (e) => {
    if (ntfDrawer && !ntfDrawer.contains(e.target) && e.target !== ntfBtn) {
      ntfDrawer.classList.add("hidden");
    }
    const sd = document.getElementById("search-dropdown");
    const si = document.getElementById("global-search-input");
    if (sd && !sd.contains(e.target) && e.target !== si) {
      sd.classList.add("hidden");
    }
  });

  // Global Search
  const searchInput = document.getElementById("global-search-input");
  const searchDropdown = document.getElementById("search-dropdown");
  let searchTimer = null;
  searchInput?.addEventListener("input", () => {
    clearTimeout(searchTimer);
    const q = searchInput.value.trim();
    if (!q) {
      searchDropdown.classList.add("hidden");
      return;
    }
    searchTimer = setTimeout(async () => {
      try {
        const res = await api(`/api/search?q=${encodeURIComponent(q)}`);
        const hits = res.results || [];
        searchDropdown.innerHTML = hits.length
          ? hits.slice(0, 12).map((h) => `
            <div class="search-hit" data-route="${escapeHtml(h.route)}" data-id="${escapeHtml(h.incident_id || h.id)}">
              <div>
                <div style="font-weight:600;font-size:13px;">${escapeHtml(h.title)}</div>
                <div style="font-size:11px;color:var(--muted);">${escapeHtml(h.subtitle)}</div>
              </div>
              <span class="badge tag-neutral">${escapeHtml(h.type)}</span>
            </div>
          `).join("")
          : `<div style="padding:14px;color:var(--muted);font-size:12px;">No matches for "${escapeHtml(q)}"</div>`;
        searchDropdown.classList.remove("hidden");
        searchDropdown.querySelectorAll(".search-hit").forEach((el) => {
          el.addEventListener("click", () => {
            const route = el.getAttribute("data-route");
            const id = el.getAttribute("data-id");
            searchDropdown.classList.add("hidden");
            navigate(route, route === "incidents" ? { id } : {});
          });
        });
      } catch { /* ignore transient search errors */ }
    }, 180);
  });

  // Keyboard shortcut '/' to focus Global Search
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)) {
      e.preventDefault();
      searchInput?.focus();
    }
    if (e.key === "Escape") {
      closeModal();
      searchDropdown?.classList.add("hidden");
      ntfDrawer?.classList.add("hidden");
    }
  });

  document.getElementById("modal-backdrop")?.addEventListener("click", (e) => {
    if (e.target.id === "modal-backdrop") closeModal();
  });

  // Live Clock
  const updateClock = () => {
    const el = document.getElementById("topbar-clock");
    if (el) el.textContent = new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC";
  };
  updateClock();
  setInterval(updateClock, 1000);

  window.addEventListener("hashchange", () => renderCurrentRoute());
  renderCurrentRoute();
}

initChrome();
