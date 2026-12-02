import {
  api,
  emptyHtml,
  errorHtml,
  escapeHtml,
  formatTime,
  loadingHtml,
  sevBadge,
  showModal,
  simBadge,
  toast,
} from "../api.js";
import {
  attachChartTooltips,
  renderAreaTrendChart,
  renderDonutChart,
  renderHorizontalBarChart,
} from "../charts.js";
import { icon } from "../icons.js";

const SEV_COLORS = {
  CRITICAL: "#ff4d5e",
  HIGH: "#ffb547",
  MEDIUM: "#647bff",
  LOW: "#31d6a3",
};

const WORKFLOW_DETAILS = {
  "Security Event": "Normalized telemetry ingested from auth, EDR, firewall, DNS, cloud IAM, or email gateways.",
  "Event Analysis": "LogMonitorAgent & PhishingAnalysisAgent run in parallel to flag anomalies and extract IOCs.",
  "AI Orchestrator": "CyberShieldOrchestrator (LangGraph/StateGraph) manages conditional routing, checkpoints, and retries.",
  "Investigation Planner": "Creates InvestigationRecord, Working Memory context, and assigns downstream enrichment tasks.",
  "Specialized AI Agents": "Five existing agents collaborate: LogMonitorAgent, PhishingAnalysisAgent, ThreatIntelAgent, VulnerabilityRiskAgent, IncidentResponseAgent.",
  "Evidence Collection": "Extracts IPs, domains, SHA-256 hashes, CVEs, and email auth headers with strict evidence provenance.",
  "Threat Correlation": "ThreatIntelAgent enriches IOCs (GeoIP/ASN/Malware) and maps behaviors to MITRE ATT&CK tactics.",
  "Risk Assessment": "VulnerabilityRiskAgent computes documented 0–100 risk scores weighted by CVSS and asset criticality.",
  "Analyst Review": "Conflicting signals and disruptive response actions pause for explicit SOC analyst human review.",
  "Approved Response": "Human Approval Center executes simulated containment only after analyst sign-off.",
  "Audit Recording": "Every ingestion, trace, investigation update, and HITL decision writes to immutable audit_logs.",
};

export async function renderOverview(root, navigate) {
  root.innerHTML = loadingHtml("Loading CYBERSHIELD AI Overview...");
  try {
    const [overview, incRes, scenariosRes, agentsRes] = await Promise.all([
      api("/api/soc/overview"),
      api("/api/incidents"),
      api("/api/scenarios"),
      api("/api/agents/status"),
    ]);
    const k = overview.kpis;
    const incidents = incRes.incidents || [];
    const scenarios = scenariosRes.scenarios || [];
    const agents = agentsRes.agents || [];

    root.innerHTML = `
      <div class="page-header">
        <div class="page-title-wrap">
          <h1>CYBERSHIELD AI Overview</h1>
          <p>Detect. Investigate. Collaborate. Decide. Defend. — Autonomous multi-agent cybersecurity operations platform.</p>
        </div>
        <div class="page-actions">
          <button class="btn" id="ov-refresh">${icon("refresh", 15)} Refresh</button>
          <button class="btn btn-primary" id="ov-copilot">${icon("sparkles", 15)} Open Intelligence Copilot</button>
        </div>
      </div>

      <div class="notice-banner">
        <span><strong>Data Provenance:</strong> ${escapeHtml(overview.data_source)} · Engine: <code>${escapeHtml(agentsRes.orchestrator_engine)}</code></span>
        <span class="badge tag-sim">Prototype Governance Active (HITL Enforced)</span>
      </div>

      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-top"><span>Total Security Events</span>${icon("activity", 15)}</div>
          <div class="kpi-value">${k.total_security_events}</div>
          <div class="kpi-sub">Normalized telemetry ingested</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-top"><span>Active Threats</span>${icon("alertTriangle", 15)}</div>
          <div class="kpi-value" style="color:var(--warning);">${k.active_threats}</div>
          <div class="kpi-sub">${k.critical_incidents} CRITICAL · ${k.pending_approvals} HITL pending</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-top"><span>Active Investigations</span>${icon("microscope", 15)}</div>
          <div class="kpi-value" style="color:var(--accent);">${k.active_investigations}</div>
          <div class="kpi-sub">Autonomous agent workflows</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-top"><span>AI Agent Health</span>${icon("cpu", 15)}</div>
          <div class="kpi-value" style="color:var(--success);font-size:22px;">${escapeHtml(k.ai_agent_health)}</div>
          <div class="kpi-sub">${k.monitored_assets} monitored assets · ${k.vulnerabilities_detected} exposures</div>
        </div>
      </div>

      <div class="grid-2" style="margin-bottom:16px;">
        <div class="card">
          <div class="card-head">
            <div>
              <h3 class="card-title">Safe Attack Simulation Lab</h3>
              <div class="card-subtitle">Generate synthetic multi-stage telemetry to test all 5 agents safely</div>
            </div>
            <span class="badge tag-sim">SAFE SANDBOX</span>
          </div>
          <div style="display:grid;gap:8px;">
            ${scenarios.map((s) => `
              <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;padding:10px 12px;border:1px solid var(--border);border-radius:10px;background:rgba(8,13,24,0.6);">
                <div>
                  <div style="font-weight:600;font-size:13px;">${escapeHtml(s.name)} ${sevBadge(s.severity_hint)}</div>
                  <div style="font-size:12px;color:var(--muted);margin-top:2px;">${escapeHtml(s.description)}</div>
                </div>
                <button class="btn btn-sm btn-primary sim-trigger-btn" data-sid="${escapeHtml(s.scenario_id)}">${icon("play", 13)} Run</button>
              </div>
            `).join("")}
          </div>
        </div>

        <div class="card">
          <div class="card-head">
            <div>
              <h3 class="card-title">5 Specialized AI Agents</h3>
              <div class="card-subtitle">Live status from CyberShieldOrchestrator</div>
            </div>
            <button class="btn btn-sm" id="ov-agents-btn">Command Center</button>
          </div>
          <div style="display:grid;gap:8px;">
            ${agents.map((ag) => `
              <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;padding:9px 12px;border:1px solid var(--border);border-radius:10px;background:rgba(8,13,24,0.5);">
                <div>
                  <div style="font-weight:700;font-size:13px;color:var(--accent);">${escapeHtml(ag.name)}</div>
                  <div style="font-size:12px;color:var(--muted);">${escapeHtml(ag.role)}</div>
                </div>
                <div style="text-align:right;">
                  <span class="badge sev-${ag.status === "Failed" ? "CRITICAL" : "LOW"}">${escapeHtml(ag.status)}</span>
                  <div style="font-size:11px;color:var(--muted);margin-top:3px;">${ag.total_persisted_runs || ag.tasks_completed} runs · ${ag.last_duration_ms}ms</div>
                </div>
              </div>
            `).join("")}
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h3 class="card-title">Priority Incidents Queue</h3>
            <div class="card-subtitle">Click any incident to inspect evidence, AI reasoning, or approve containment actions</div>
          </div>
          <button class="btn btn-sm" id="ov-inc-btn">View All Incidents</button>
        </div>
        ${incidents.length ? `
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Incident ID</th>
                  <th>Title</th>
                  <th>Severity</th>
                  <th>Risk</th>
                  <th>Status</th>
                  <th>Assets</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                ${incidents.slice(0, 6).map((inc) => `
                  <tr class="ov-inc-row" data-id="${escapeHtml(inc.incident_id)}" style="cursor:pointer;">
                    <td><code>${escapeHtml(inc.incident_id)}</code> ${simBadge(inc.is_simulated)}</td>
                    <td><strong>${escapeHtml(inc.title)}</strong></td>
                    <td>${sevBadge(inc.severity)}</td>
                    <td><strong>${inc.risk_score}</strong>/100</td>
                    <td><span class="badge tag-neutral">${escapeHtml(inc.status)}</span></td>
                    <td>${escapeHtml((inc.affected_assets || []).join(", ") || "—")}</td>
                    <td style="font-size:12px;color:var(--muted);">${escapeHtml(formatTime(inc.created_at))}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        ` : emptyHtml("No incidents yet", "Run a safe scenario above to initiate an agentic investigation.")}
      </div>
    `;

    root.querySelector("#ov-refresh")?.addEventListener("click", () => renderOverview(root, navigate));
    root.querySelector("#ov-copilot")?.addEventListener("click", () => navigate("copilot"));
    root.querySelector("#ov-agents-btn")?.addEventListener("click", () => navigate("agents"));
    root.querySelector("#ov-inc-btn")?.addEventListener("click", () => navigate("incidents"));

    root.querySelectorAll(".ov-inc-row").forEach((row) => {
      row.addEventListener("click", () => navigate("incidents", { id: row.getAttribute("data-id") }));
    });
    root.querySelectorAll(".sim-trigger-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const sid = btn.getAttribute("data-sid");
        btn.disabled = true;
        try {
          toast(`Running 5-agent simulation (${sid})...`);
          const inc = await api("/api/simulate", {
            method: "POST",
            body: JSON.stringify({ scenario_id: sid }),
          });
          toast(`Incident ${inc.incident_id} created (${inc.severity})`);
          navigate("incidents", { id: inc.incident_id });
        } catch (err) {
          toast(err.message, "error");
          btn.disabled = false;
        }
      });
    });
  } catch (err) {
    root.innerHTML = errorHtml(err);
  }
}

export async function renderSocDashboard(root) {
  let days = 30;
  let severity = "ALL";

  async function load() {
    root.innerHTML = loadingHtml("Loading Executive SOC Dashboard...");
    try {
      const data = await api(`/api/soc/overview?days=${days}&severity=${encodeURIComponent(severity)}`);
      const k = data.kpis;
      const c = data.charts;

      root.innerHTML = `
        <div class="page-header">
          <div class="page-title-wrap">
            <h1>Executive SOC Dashboard</h1>
            <p>Real-time organizational security posture derived directly from persisted platform telemetry.</p>
          </div>
          <div class="page-actions">
            <select class="select" id="soc-days" style="width:auto;">
              <option value="7" ${days === 7 ? "selected" : ""}>Last 7 Days</option>
              <option value="30" ${days === 30 ? "selected" : ""}>Last 30 Days</option>
              <option value="90" ${days === 90 ? "selected" : ""}>Last 90 Days</option>
            </select>
            <select class="select" id="soc-sev" style="width:auto;">
              <option value="ALL" ${severity === "ALL" ? "selected" : ""}>All Severities</option>
              <option value="CRITICAL" ${severity === "CRITICAL" ? "selected" : ""}>CRITICAL</option>
              <option value="HIGH" ${severity === "HIGH" ? "selected" : ""}>HIGH</option>
              <option value="MEDIUM" ${severity === "MEDIUM" ? "selected" : ""}>MEDIUM</option>
              <option value="LOW" ${severity === "LOW" ? "selected" : ""}>LOW</option>
            </select>
            <button class="btn" id="soc-refresh">${icon("refresh", 15)} Refresh</button>
          </div>
        </div>

        <div class="notice-banner">
          <span><strong>Source Indicator:</strong> ${escapeHtml(data.data_source)}</span>
          <span class="badge tag-neutral">Filter: ${escapeHtml(severity)} · ${days}d</span>
        </div>

        <div class="kpi-grid">
          <div class="kpi-card"><div class="kpi-top"><span>Total Security Events</span>${icon("activity", 14)}</div><div class="kpi-value">${k.total_security_events}</div><div class="kpi-sub">Telemetry records</div></div>
          <div class="kpi-card"><div class="kpi-top"><span>Active Threats</span>${icon("alertTriangle", 14)}</div><div class="kpi-value" style="color:var(--warning);">${k.active_threats}</div><div class="kpi-sub">Analyzing / Awaiting approval</div></div>
          <div class="kpi-card"><div class="kpi-top"><span>Critical Incidents</span>${icon("shield", 14)}</div><div class="kpi-value" style="color:var(--critical);">${k.critical_incidents}</div><div class="kpi-sub">Immediate escalation</div></div>
          <div class="kpi-card"><div class="kpi-top"><span>High-Risk Alerts</span>${icon("radar", 14)}</div><div class="kpi-value" style="color:var(--warning);">${k.high_risk_alerts}</div><div class="kpi-sub">High + Critical events</div></div>
          <div class="kpi-card"><div class="kpi-top"><span>Active Investigations</span>${icon("microscope", 14)}</div><div class="kpi-value" style="color:var(--accent);">${k.active_investigations}</div><div class="kpi-sub">Orchestrator pipelines</div></div>
          <div class="kpi-card"><div class="kpi-top"><span>Vulnerabilities Detected</span>${icon("bug", 14)}</div><div class="kpi-value">${k.vulnerabilities_detected}</div><div class="kpi-sub">${k.remediated_verified} verified fixed</div></div>
          <div class="kpi-card"><div class="kpi-top"><span>Monitored Assets</span>${icon("network", 14)}</div><div class="kpi-value">${k.monitored_assets}</div><div class="kpi-sub">Registered asset inventory</div></div>
          <div class="kpi-card"><div class="kpi-top"><span>AI Agent Health</span>${icon("cpu", 14)}</div><div class="kpi-value" style="color:var(--success);font-size:22px;">${escapeHtml(k.ai_agent_health)}</div><div class="kpi-sub">${k.pending_approvals} HITL pending</div></div>
        </div>

        <div class="grid-2" style="margin-bottom:16px;">
          <div class="card">
            <div class="card-head"><h3 class="card-title">1. Threat Activity &amp; Risk Trend Over Time</h3><span class="card-subtitle">Avg risk score per window</span></div>
            ${renderAreaTrendChart(c.threat_activity_over_time)}
          </div>
          <div class="card">
            <div class="card-head"><h3 class="card-title">2. Severity Distribution</h3><span class="card-subtitle">By incident classification</span></div>
            ${renderDonutChart(c.severity_distribution, { colorMap: SEV_COLORS })}
          </div>
          <div class="card">
            <div class="card-head"><h3 class="card-title">3. Incident Classification</h3><span class="card-subtitle">Attack category breakdown</span></div>
            ${renderHorizontalBarChart(c.incident_classification)}
          </div>
          <div class="card">
            <div class="card-head"><h3 class="card-title">4. Security Event Sources</h3><span class="card-subtitle">Telemetry ingestion channels</span></div>
            ${renderHorizontalBarChart(c.security_event_sources)}
          </div>
          <div class="card">
            <div class="card-head"><h3 class="card-title">5. Detection Trends (Events per Batch)</h3><span class="card-subtitle">Correlated detections</span></div>
            ${renderAreaTrendChart(c.threat_activity_over_time, { yKey: "incidents", label: "Incidents" })}
          </div>
          <div class="card">
            <div class="card-head"><h3 class="card-title">6. Incident Resolution Performance</h3><span class="card-subtitle">Workflow containment status</span></div>
            ${renderDonutChart(c.incident_resolution)}
          </div>
          <div class="card">
            <div class="card-head"><h3 class="card-title">7. Agent Activity Distribution</h3><span class="card-subtitle">Persisted execution traces per agent</span></div>
            ${renderHorizontalBarChart(c.agent_activity_distribution)}
          </div>
          <div class="card">
            <div class="card-head"><h3 class="card-title">8. Asset Risk Distribution</h3><span class="card-subtitle">Peak observed risk (0–100)</span></div>
            ${renderHorizontalBarChart(c.asset_risk_distribution, { valueKey: "score" })}
          </div>
        </div>
      `;

      attachChartTooltips(root);
      root.querySelector("#soc-days")?.addEventListener("change", (e) => { days = Number(e.target.value); load(); });
      root.querySelector("#soc-sev")?.addEventListener("change", (e) => { severity = e.target.value; load(); });
      root.querySelector("#soc-refresh")?.addEventListener("click", load);
    } catch (err) {
      root.innerHTML = errorHtml(err);
    }
  }

  await load();
}

export async function renderLiveThreatMonitor(root, navigate) {
  let filters = { severity: "", source: "", q: "" };
  let autoPoll = false;
  let pollTimer = null;

  async function loadEvents() {
    const params = new URLSearchParams();
    if (filters.severity) params.set("severity", filters.severity);
    if (filters.source) params.set("source", filters.source);
    if (filters.q) params.set("q", filters.q);

    try {
      const data = await api(`/api/events?${params.toString()}`);
      const events = data.events || [];
      const tbody = root.querySelector("#monitor-tbody");
      if (!tbody) return;

      if (!events.length) {
        tbody.innerHTML = `<tr><td colspan="10">${emptyHtml("No security events match the active filters")}</td></tr>`;
        return;
      }

      tbody.innerHTML = events.map((ev) => `
        <tr>
          <td><code>${escapeHtml(ev.event_id)}</code><div style="margin-top:3px;">${simBadge(ev.is_simulated)}</div></td>
          <td style="font-size:12px;color:var(--muted);white-space:nowrap;">${escapeHtml(formatTime(ev.timestamp))}</td>
          <td><code>${escapeHtml(ev.source_ip)}</code></td>
          <td><code>${escapeHtml(ev.dest_ip || "—")}</code></td>
          <td><span class="badge tag-neutral">${escapeHtml(ev.category)}</span></td>
          <td>${sevBadge(ev.severity)}</td>
          <td><strong>${escapeHtml(ev.host)}</strong><div style="font-size:11px;color:var(--muted);">${escapeHtml(ev.user)}</div></td>
          <td style="min-width:220px;">${escapeHtml(ev.explanation)}</td>
          <td><strong>${Math.round((ev.confidence || 0) * 100)}%</strong></td>
          <td>
            <div><span class="badge tag-ai">${escapeHtml(ev.investigation_status)}</span></div>
            <div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:6px;">
              <button class="btn btn-sm ev-open-btn" data-id="${escapeHtml(ev.event_id)}">Open</button>
              <button class="btn btn-sm ev-review-btn" data-id="${escapeHtml(ev.event_id)}">Reviewed</button>
              <button class="btn btn-sm btn-warn ev-escalate-btn" data-id="${escapeHtml(ev.event_id)}">Escalate</button>
            </div>
          </td>
        </tr>
      `).join("");

      tbody.querySelectorAll(".ev-open-btn").forEach((b) => {
        b.addEventListener("click", () => openEventModal(b.getAttribute("data-id")));
      });
      tbody.querySelectorAll(".ev-review-btn").forEach((b) => {
        b.addEventListener("click", async () => {
          const id = b.getAttribute("data-id");
          try {
            await api(`/api/events/${id}/review`, { method: "POST", body: JSON.stringify({ status: "REVIEWED" }) });
            toast(`Event ${id} marked reviewed`);
            loadEvents();
          } catch (err) { toast(err.message, "error"); }
        });
      });
      tbody.querySelectorAll(".ev-escalate-btn").forEach((b) => {
        b.addEventListener("click", async () => {
          const id = b.getAttribute("data-id");
          b.disabled = true;
          try {
            toast(`Escalating event ${id} through 5-agent orchestrator...`);
            const res = await api(`/api/events/${id}/escalate`, { method: "POST", body: JSON.stringify({}) });
            toast(`Escalated to ${res.incident.incident_id}`);
            navigate("incidents", { id: res.incident.incident_id });
          } catch (err) {
            toast(err.message, "error");
            b.disabled = false;
          }
        });
      });
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function openEventModal(eventId) {
    const events = (await api(`/api/events?q=${encodeURIComponent(eventId)}`)).events || [];
    const ev = events.find((e) => e.event_id === eventId);
    if (!ev) return;
    const related = (await api(`/api/events?q=${encodeURIComponent(ev.host)}`)).events || [];

    showModal(`
      <div class="card-head">
        <div>
          <h2 style="margin:0;">Alert Inspector · <code>${escapeHtml(ev.event_id)}</code></h2>
          <div class="card-subtitle">${escapeHtml(ev.category)} · Host: ${escapeHtml(ev.host)} · Assigned: ${escapeHtml(ev.assigned_to)}</div>
        </div>
        <button class="btn btn-sm" id="modal-close-btn">Close</button>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;">
        ${sevBadge(ev.severity)}
        <span class="badge tag-ai">Status: ${escapeHtml(ev.investigation_status)}</span>
        <span class="badge tag-neutral">Confidence: ${Math.round((ev.confidence || 0) * 100)}%</span>
        ${simBadge(ev.is_simulated)}
        ${ev.incident_id ? `<button class="btn btn-sm btn-primary" id="ev-goto-inc">Open ${escapeHtml(ev.incident_id)}</button>` : ""}
      </div>
      <p><strong>Detection Explanation:</strong> ${escapeHtml(ev.explanation)}</p>
      <div class="grid-2" style="margin-bottom:14px;">
        <div>
          <label class="field-label">Assign Investigation</label>
          <div style="display:flex;gap:6px;">
            <input class="input" id="ev-assign-input" value="${escapeHtml(ev.assigned_to || "SOC-Analyst")}" />
            <button class="btn btn-sm" id="ev-assign-save">Assign</button>
          </div>
        </div>
        <div>
          <label class="field-label">Add Analyst Note</label>
          <div style="display:flex;gap:6px;">
            <input class="input" id="ev-note-input" placeholder="Verification note..." />
            <button class="btn btn-sm btn-primary" id="ev-note-save">Save</button>
          </div>
        </div>
      </div>
      <div style="margin-bottom:14px;">
        <strong>Analyst Notes (${(ev.analyst_notes || []).length}):</strong>
        ${(ev.analyst_notes || []).length ? ev.analyst_notes.map((n) => `<div style="font-size:12px;margin-top:4px;color:var(--muted);">[${escapeHtml(formatTime(n.timestamp))}] <strong>${escapeHtml(n.actor)}</strong>: ${escapeHtml(n.note)}</div>`).join("") : `<div style="font-size:12px;color:var(--muted);">None yet.</div>`}
      </div>
      <div>
        <strong>Related Events on <code>${escapeHtml(ev.host)}</code> (${related.length}):</strong>
        <div style="max-height:160px;overflow-y:auto;margin-top:6px;">
          ${related.slice(0, 8).map((r) => `<div style="font-size:12px;padding:6px;border-bottom:1px solid var(--border);"><code>${escapeHtml(r.event_id)}</code> · ${sevBadge(r.severity)} · ${escapeHtml(r.action)} (${escapeHtml(r.source_ip)})</div>`).join("")}
        </div>
      </div>
    `);

    document.getElementById("modal-close-btn")?.addEventListener("click", () => {
      document.getElementById("modal-backdrop")?.classList.add("hidden");
    });
    document.getElementById("ev-goto-inc")?.addEventListener("click", () => {
      document.getElementById("modal-backdrop")?.classList.add("hidden");
      navigate("incidents", { id: ev.incident_id });
    });
    document.getElementById("ev-assign-save")?.addEventListener("click", async () => {
      const assigned_to = document.getElementById("ev-assign-input").value;
      try {
        await api(`/api/events/${ev.event_id}/assign`, { method: "POST", body: JSON.stringify({ assigned_to }) });
        toast("Event assigned");
        openEventModal(ev.event_id);
        loadEvents();
      } catch (err) { toast(err.message, "error"); }
    });
    document.getElementById("ev-note-save")?.addEventListener("click", async () => {
      const note = document.getElementById("ev-note-input").value;
      try {
        await api(`/api/events/${ev.event_id}/note`, { method: "POST", body: JSON.stringify({ note }) });
        toast("Analyst note saved");
        openEventModal(ev.event_id);
        loadEvents();
      } catch (err) { toast(err.message, "error"); }
    });
  }

  function openIngestModal() {
    const sample = JSON.stringify([
      {
        source: "edr",
        host: "ws-hr-14",
        user: "elena.vance",
        source_ip: "45.155.205.91",
        action: "MALWARE_DROPPER",
        status: "ALERT",
        file_hash: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        details: "Encoded PowerShell beacon dropped CobaltStrike stager",
      },
    ], null, 2);

    showModal(`
      <div class="card-head">
        <h2 style="margin:0;">Ingest Multi-Source Security Telemetry</h2>
        <button class="btn btn-sm" id="ing-close">Close</button>
      </div>
      <div style="margin-bottom:10px;">
        <label class="field-label">Incident Title Hint (optional)</label>
        <input class="input" id="ing-title" placeholder="e.g., Suspicious EDR Activity on ws-hr-14" />
      </div>
      <div style="margin-bottom:12px;">
        <label class="field-label">Telemetry Events JSON Array (auth, edr, firewall, dns, cloud_iam, email)</label>
        <textarea class="textarea" id="ing-json" style="min-height:180px;">${escapeHtml(sample)}</textarea>
      </div>
      <div style="display:flex;justify-content:flex-end;gap:8px;">
        <button class="btn btn-primary" id="ing-submit">Ingest &amp; Run 5-Agent Investigation</button>
      </div>
    `);
    document.getElementById("ing-close")?.addEventListener("click", () => {
      document.getElementById("modal-backdrop")?.classList.add("hidden");
    });
    document.getElementById("ing-submit")?.addEventListener("click", async () => {
      try {
        const events = JSON.parse(document.getElementById("ing-json").value);
        const title = document.getElementById("ing-title").value;
        const inc = await api("/api/ingest/logs", { method: "POST", body: JSON.stringify({ title, events }) });
        document.getElementById("modal-backdrop")?.classList.add("hidden");
        toast(`Telemetry correlated into ${inc.incident_id}`);
        loadEvents();
      } catch (err) { toast(err.message, "error"); }
    });
  }

  root.innerHTML = `
    <div class="page-header">
      <div class="page-title-wrap">
        <h1>Live Threat Monitor</h1>
        <p>Multi-source normalized telemetry stream with detection explanations, analyst triage, and escalation.</p>
      </div>
      <div class="page-actions">
        <button class="btn" id="mon-poll-btn">${icon("activity", 15)} Auto-Refresh: OFF</button>
        <button class="btn btn-primary" id="mon-ingest-btn">+ Ingest Logs</button>
      </div>
    </div>

    <div class="notice-banner warn">
      <span><strong>Monitoring Mode:</strong> Simulated / Local Telemetry Stream (explicitly labeled until live SIEM webhook/Syslog collector is connected).</span>
      <span class="badge tag-sim">SIMULATED STREAM</span>
    </div>

    <div class="card" style="margin-bottom:16px;">
      <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;">
        <input class="input" id="mon-search" style="max-width:260px;" placeholder="Filter IP, host, user, explanation..." />
        <select class="select" id="mon-sev" style="width:auto;">
          <option value="">All Severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>
        <select class="select" id="mon-src" style="width:auto;">
          <option value="">All Sources / Categories</option>
          <option value="firewall">Network (Firewall)</option>
          <option value="dns">Network (DNS)</option>
          <option value="auth">Authentication</option>
          <option value="edr">Endpoint (EDR)</option>
          <option value="cloud_iam">Cloud IAM</option>
          <option value="email">Email</option>
          <option value="suspicious">Suspicious Activity Only</option>
        </select>
        <button class="btn btn-sm" id="mon-refresh-btn">${icon("refresh", 14)} Apply</button>
      </div>
    </div>

    <div class="card">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Event ID</th>
              <th>Timestamp</th>
              <th>Source IP</th>
              <th>Dest IP</th>
              <th>Category</th>
              <th>Severity</th>
              <th>Affected Asset</th>
              <th>Detection Explanation</th>
              <th>Confidence</th>
              <th>Status &amp; Actions</th>
            </tr>
          </thead>
          <tbody id="monitor-tbody">
            <tr><td colspan="10">${loadingHtml("Loading events...")}</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  `;

  root.querySelector("#mon-search")?.addEventListener("input", (e) => { filters.q = e.target.value; loadEvents(); });
  root.querySelector("#mon-sev")?.addEventListener("change", (e) => { filters.severity = e.target.value; loadEvents(); });
  root.querySelector("#mon-src")?.addEventListener("change", (e) => { filters.source = e.target.value; loadEvents(); });
  root.querySelector("#mon-refresh-btn")?.addEventListener("click", loadEvents);
  root.querySelector("#mon-ingest-btn")?.addEventListener("click", openIngestModal);
  root.querySelector("#mon-poll-btn")?.addEventListener("click", (e) => {
    autoPoll = !autoPoll;
    e.currentTarget.innerHTML = `${icon("activity", 15)} Auto-Refresh: ${autoPoll ? "ON (10s)" : "OFF"}`;
    if (pollTimer) clearInterval(pollTimer);
    if (autoPoll) pollTimer = setInterval(loadEvents, 10000);
  });

  await loadEvents();
  return () => { if (pollTimer) clearInterval(pollTimer); };
}

export async function renderAgentCommandCenter(root, navigate) {
  root.innerHTML = loadingHtml("Loading AI Agent Command Center...");
  try {
    const [statusData, msgData] = await Promise.all([
      api("/api/agents/status"),
      api("/api/collaboration/messages"),
    ]);
    const agents = statusData.agents || [];
    const nodes = statusData.workflow_nodes || [];
    const messages = msgData.messages || [];
    let selectedNode = nodes[4] || "Specialized AI Agents";

    function renderWorkflowSvg() {
      const boxW = 148;
      const boxH = 54;
      const cols = 4;
      const gapX = 28;
      const gapY = 28;
      const positions = nodes.map((label, idx) => {
        const row = Math.floor(idx / cols);
        const col = idx % cols;
        const x = 14 + col * (boxW + gapX);
        const y = 14 + row * (boxH + gapY);
        return { label, x, y, idx };
      });
      const svgW = cols * (boxW + gapX);
      const svgH = Math.ceil(nodes.length / cols) * (boxH + gapY) + 10;

      const lines = positions.slice(0, -1).map((p, i) => {
        const next = positions[i + 1];
        const x1 = p.x + boxW / 2;
        const y1 = p.y + boxH / 2;
        const x2 = next.x + boxW / 2;
        const y2 = next.y + boxH / 2;
        return `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="rgba(0,213,255,0.4)" stroke-width="2" stroke-dasharray="4 3"/>`;
      }).join("");

      const rects = positions.map((p) => {
        const isSel = p.label === selectedNode;
        const stroke = isSel ? "#00d5ff" : "rgba(148,163,184,0.3)";
        const fill = isSel ? "#16243b" : "#0c1322";
        return `
          <g class="wf-node" data-node="${escapeHtml(p.label)}" style="cursor:pointer;">
            <rect x="${p.x}" y="${p.y}" width="${boxW}" height="${boxH}" rx="10" fill="${fill}" stroke="${stroke}" stroke-width="${isSel ? 2.2 : 1.3}"/>
            <text x="${p.x + 10}" y="${p.y + 18}" fill="#31d6a3" font-size="9" font-weight="700">STEP ${p.idx + 1} · ACTIVE</text>
            <text x="${p.x + 10}" y="${p.y + 36}" fill="#F4F7FC" font-size="11" font-weight="700">${escapeHtml(p.label)}</text>
          </g>`;
      }).join("");

      return `<svg viewBox="0 0 ${svgW} ${svgH}" width="100%" style="max-height:290px;">${lines}${rects}</svg>`;
    }

    root.innerHTML = `
      <div class="page-header">
        <div class="page-title-wrap">
          <h1>AI Agent Command Center</h1>
          <p>Live orchestrator state graph, 5 specialized agents, execution history, and collaboration timeline.</p>
        </div>
        <div class="page-actions">
          <button class="btn" id="cmd-refresh">${icon("refresh", 15)} Refresh</button>
          <button class="btn btn-primary" id="cmd-inv-btn">${icon("microscope", 15)} Investigations</button>
        </div>
      </div>

      <div class="card" style="margin-bottom:16px;">
        <div class="card-head">
          <div>
            <h3 class="card-title">Interactive Multi-Agent Workflow Graph</h3>
            <div class="card-subtitle">Engine: <code>${escapeHtml(statusData.orchestrator_engine)}</code> · Click any node to inspect state &amp; role</div>
          </div>
          <span class="badge tag-ai">Parallel Triage + Sequential Correlation</span>
        </div>
        <div id="wf-graph-host">${renderWorkflowSvg()}</div>
        <div id="wf-detail" style="margin-top:12px;padding:12px 14px;border-radius:10px;background:rgba(8,13,24,0.7);border:1px solid var(--border-strong);">
          <strong>${escapeHtml(selectedNode)}:</strong> ${escapeHtml(WORKFLOW_DETAILS[selectedNode] || "")}
        </div>
      </div>

      <div class="grid-2" style="margin-bottom:16px;">
        ${agents.map((ag) => `
          <div class="card">
            <div class="card-head">
              <div>
                <h3 class="card-title" style="color:var(--accent);">${escapeHtml(ag.name)}</h3>
                <div class="card-subtitle">${escapeHtml(ag.role)}</div>
              </div>
              <span class="badge sev-${ag.status === "Failed" ? "CRITICAL" : "LOW"}">${escapeHtml(ag.status)}</span>
            </div>
            <p style="font-size:13px;color:var(--muted);margin:0 0 10px;">${escapeHtml(ag.purpose)}</p>
            <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:8px;font-size:12px;margin-bottom:10px;">
              <div style="background:#080d18;padding:8px;border-radius:8px;">
                <div style="color:var(--muted);font-size:10px;">COMPLETED</div>
                <strong>${ag.total_persisted_runs || ag.tasks_completed}</strong>
              </div>
              <div style="background:#080d18;padding:8px;border-radius:8px;">
                <div style="color:var(--muted);font-size:10px;">FAILURES</div>
                <strong>${ag.failures}</strong>
              </div>
              <div style="background:#080d18;padding:8px;border-radius:8px;">
                <div style="color:var(--muted);font-size:10px;">LAST DURATION</div>
                <strong>${ag.last_duration_ms} ms</strong>
              </div>
            </div>
            <div style="font-size:12px;margin-bottom:8px;">
              <strong>Current Task:</strong> ${escapeHtml(ag.current_task)}<br/>
              <strong>Last Execution:</strong> ${escapeHtml(formatTime(ag.last_execution))}
            </div>
            <div style="font-size:12px;margin-bottom:10px;">
              <strong>Authorized Tools:</strong> ${(ag.tools || []).map((t) => `<span class="badge tag-neutral">${escapeHtml(t)}</span>`).join(" ")}
            </div>
            <details>
              <summary style="cursor:pointer;font-size:12px;color:var(--accent);">Recent Execution History (${(ag.execution_history || []).length})</summary>
              <div style="margin-top:8px;max-height:150px;overflow-y:auto;">
                ${(ag.execution_history || []).map((h) => `
                  <div style="font-size:11px;padding:6px 0;border-bottom:1px solid var(--border);">
                    <code>${escapeHtml(h.trace_id)}</code> · <strong>${escapeHtml(h.status)}</strong> (${h.duration_ms}ms) — ${escapeHtml(h.task_name)}
                  </div>
                `).join("") || "<span style='font-size:11px;color:var(--muted);'>No runs yet.</span>"}
              </div>
            </details>
          </div>
        `).join("")}
      </div>

      <div class="card">
        <div class="card-head">
          <h3 class="card-title">Agent Communication &amp; Evidence Handoff Timeline</h3>
          <span class="card-subtitle">Structured orchestrator dispatches, handoffs, and conflict flags</span>
        </div>
        ${messages.length ? messages.slice(0, 15).map((m) => `
          <div class="timeline-item">
            <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:6px;">
              <div>
                <strong>${escapeHtml(m.sender)}</strong> &rarr; <strong>${escapeHtml(m.recipient)}</strong>
                <span class="badge ${m.message_type === "CONFLICT_FLAG" ? "sev-CRITICAL" : "tag-ai"}">${escapeHtml(m.message_type)}</span>
                <code>${escapeHtml(m.investigation_id)}</code>
              </div>
              <span style="font-size:11px;color:var(--muted);">${escapeHtml(formatTime(m.timestamp))}</span>
            </div>
            <div style="font-size:13px;margin-top:4px;">${escapeHtml(m.summary)}</div>
            ${(m.evidence_refs || []).length ? `<div style="font-size:11px;color:var(--muted);margin-top:3px;">Evidence Refs: ${m.evidence_refs.map((r) => `<code>${escapeHtml(r)}</code>`).join(", ")}</div>` : ""}
          </div>
        `).join("") : emptyHtml("No collaboration messages yet")}
      </div>
    `;

    function bindWorkflowClicks() {
      root.querySelectorAll(".wf-node").forEach((g) => {
        g.addEventListener("click", () => {
          selectedNode = g.getAttribute("data-node");
          root.querySelector("#wf-graph-host").innerHTML = renderWorkflowSvg();
          root.querySelector("#wf-detail").innerHTML = `<strong>${escapeHtml(selectedNode)}:</strong> ${escapeHtml(WORKFLOW_DETAILS[selectedNode] || "")}`;
          bindWorkflowClicks();
        });
      });
    }

    bindWorkflowClicks();
    root.querySelector("#cmd-refresh")?.addEventListener("click", () => renderAgentCommandCenter(root, navigate));
    root.querySelector("#cmd-inv-btn")?.addEventListener("click", () => navigate("investigations"));
  } catch (err) {
    root.innerHTML = errorHtml(err);
  }
}
