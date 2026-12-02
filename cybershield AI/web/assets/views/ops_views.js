import {
  api,
  downloadTextFile,
  emptyHtml,
  errorHtml,
  escapeHtml,
  formatTime,
  loadingHtml,
  sevBadge,
  simBadge,
  toast,
} from "../api.js";
import {
  attachChartTooltips,
  renderDonutChart,
  renderHorizontalBarChart,
  renderRiskGauge,
} from "../charts.js";
import { icon } from "../icons.js";

export async function renderIncidents(root, navigate, params = {}) {
  let selectedId = params.id || null;
  let activeTab = "overview";

  async function load() {
    root.innerHTML = loadingHtml("Loading Incident Management Workspace...");
    try {
      const [incRes, auditRes] = await Promise.all([api("/api/incidents"), api("/api/audit")]);
      const incidents = incRes.incidents || [];
      const audits = auditRes.audit_logs || [];
      if (!selectedId && incidents.length) selectedId = incidents[0].incident_id;
      const sel = incidents.find((i) => i.incident_id === selectedId) || incidents[0] || null;
      if (sel) selectedId = sel.incident_id;

      function renderDetailTab(inc) {
        if (activeTab === "overview") {
          return `
            <div style="padding:14px;border-radius:10px;background:#080d18;border:1px solid var(--border);margin-bottom:14px;">
              <strong style="color:var(--accent);">Executive Summary (${escapeHtml(inc.llm_mode)}):</strong>
              <p style="margin:6px 0 0;">${escapeHtml(inc.executive_summary)}</p>
            </div>
            ${inc.triage_summary ? `
              <div class="notice-banner" style="margin-bottom:14px;">
                <span><strong>AI Alert Triage:</strong> ${escapeHtml(inc.triage_summary.rationale)}</span>
                <span class="badge tag-neutral">FP Filtered: ${inc.triage_summary.false_positives_filtered}</span>
              </div>` : ""}
            <div class="grid-2" style="margin-bottom:14px;">
              <div style="padding:12px;border-radius:10px;background:#080d18;border:1px solid var(--border);">
                <strong>Affected Assets</strong>
                <div style="margin-top:6px;">${(inc.affected_assets || []).map((a) => `<span class="badge tag-neutral">${escapeHtml(a)}</span>`).join(" ") || "N/A"}</div>
              </div>
              <div style="padding:12px;border-radius:10px;background:#080d18;border:1px solid var(--border);">
                <strong>Affected Users</strong>
                <div style="margin-top:6px;">${(inc.affected_users || []).map((u) => `<span class="badge tag-neutral">${escapeHtml(u)}</span>`).join(" ") || "N/A"}</div>
              </div>
            </div>
            <div>
              <strong>Analyst Notes (${(inc.analyst_notes || []).length}):</strong>
              <div style="margin:6px 0 10px;">
                ${(inc.analyst_notes || []).map((n) => `<div style="font-size:12px;padding:6px 0;border-bottom:1px solid var(--border);">[${escapeHtml(formatTime(n.timestamp))}] <strong>${escapeHtml(n.actor)}</strong>: ${escapeHtml(n.note)}</div>`).join("") || `<span style="font-size:12px;color:var(--muted);">No analyst notes yet.</span>`}
              </div>
              <div style="display:flex;gap:8px;">
                <input class="input" id="inc-note-input" placeholder="Add analyst investigation note..." />
                <button class="btn btn-sm btn-primary" id="inc-note-save">Add Note</button>
              </div>
            </div>
          `;
        }
        if (activeTab === "evidence") {
          return `
            <div style="margin-bottom:14px;">
              <strong>IOCs (${(inc.iocs || []).length}):</strong>
              <div style="margin-top:6px;display:flex;flex-wrap:wrap;gap:6px;">
                ${(inc.iocs || []).map((x) => `<span class="badge sev-CRITICAL">${escapeHtml(x)}</span>`).join("") || "<span style='color:var(--muted);'>None matched</span>"}
              </div>
            </div>
            <div style="margin-bottom:14px;">
              <strong>Threat Intel Enrichments (GeoIP, ASN, Domains, Malware Hashes):</strong>
              ${(inc.threat_intel_enrichments || []).map((e) => `
                <div style="padding:10px;margin-top:6px;border-radius:8px;background:#080d18;border:1px solid var(--border);">
                  <strong>${escapeHtml(e.ioc_type)}: <code>${escapeHtml(e.value)}</code></strong> ${sevBadge(e.reputation === "MALICIOUS" ? "CRITICAL" : "HIGH")}
                  <div style="font-size:12px;color:var(--muted);margin-top:3px;">${escapeHtml(e.attribution)} ${e.geolocation ? `· ${escapeHtml(e.geolocation)}` : ""} ${e.asn ? `· ${escapeHtml(e.asn)}` : ""}</div>
                </div>
              `).join("") || "<p style='color:var(--muted);font-size:12px;'>No enrichments matched.</p>"}
            </div>
            <div>
              <strong>MITRE ATT&amp;CK &amp; Vulnerabilities:</strong>
              <div style="margin-top:6px;display:flex;flex-wrap:wrap;gap:6px;">
                ${(inc.mitre_mappings || []).map((m) => `<span class="badge tag-ai">${escapeHtml(m.technique_id)} · ${escapeHtml(m.technique_name)} (${escapeHtml(m.tactic)})</span>`).join("")}
              </div>
              ${(inc.vulnerabilities || []).map((v) => `<div style="margin-top:8px;font-size:12px;"><strong>${escapeHtml(v.cve_id)}</strong> (CVSS ${v.cvss_score}) on <code>${escapeHtml(v.affected_asset)}</code> — ${escapeHtml(v.title)}</div>`).join("")}
              ${(inc.config_exposures || []).map((c) => `<div style="margin-top:6px;font-size:12px;color:var(--muted);"><strong>${escapeHtml(c.finding_type)}</strong> on <code>${escapeHtml(c.asset)}</code>: ${escapeHtml(c.detail)}</div>`).join("")}
            </div>
          `;
        }
        if (activeTab === "timeline") {
          return (inc.timeline || []).length
            ? inc.timeline.map((t) => `
              <div class="timeline-item">
                <div><strong>${escapeHtml(t.source)}</strong> · <code>${escapeHtml(t.host)}</code> · ${escapeHtml(t.actor)} <span style="font-size:11px;color:var(--muted);">${escapeHtml(formatTime(t.timestamp))}</span></div>
                <div style="font-size:13px;color:var(--muted);margin-top:2px;">${escapeHtml(t.summary)}</div>
              </div>
            `).join("")
            : emptyHtml("No timeline events recorded");
        }
        if (activeTab === "alerts") {
          return (inc.raw_events || []).length ? `
            <div class="table-wrap">
              <table>
                <thead><tr><th>Event ID</th><th>Source</th><th>Host</th><th>User</th><th>Action</th><th>Details</th></tr></thead>
                <tbody>
                  ${inc.raw_events.map((r) => `
                    <tr>
                      <td><code>${escapeHtml(r.event_id || "—")}</code></td>
                      <td>${escapeHtml(r.source)}</td>
                      <td><code>${escapeHtml(r.host)}</code></td>
                      <td>${escapeHtml(r.user)}</td>
                      <td>${escapeHtml(r.action)}</td>
                      <td style="font-size:12px;color:var(--muted);">${escapeHtml(r.details)}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          ` : emptyHtml("No related telemetry events");
        }
        if (activeTab === "ai") {
          return `
            <div style="padding:12px 14px;border-radius:10px;background:rgba(167,139,250,0.08);border:1px solid rgba(167,139,250,0.3);margin-bottom:14px;">
              <strong>AI Decision Intelligence (${escapeHtml(inc.incident_id)}):</strong>
              <ul style="margin:6px 0 0;padding-left:18px;font-size:12px;">
                ${(inc.explainability_notes || []).map((n) => `<li>${escapeHtml(n)}</li>`).join("")}
                <li><strong>Alternative Explanation Check:</strong> ${inc.severity === "LOW" ? "Activity matches authorized administrative baseline." : "Verify whether legitimate automation or emergency maintenance accounts for these alerts before containment."}</li>
              </ul>
            </div>
            ${(inc.agent_traces || []).map((t) => `
              <div style="padding:12px;margin-bottom:8px;border-radius:10px;background:#080d18;border:1px solid var(--border);">
                <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:6px;">
                  <strong style="color:var(--accent);">${escapeHtml(t.agent_name)}</strong>
                  <span class="badge tag-neutral">${escapeHtml(t.status)} · Conf ${Math.round((t.confidence || 0) * 100)}% · ${t.duration_ms}ms</span>
                </div>
                <div style="font-size:13px;margin-top:4px;">${escapeHtml(t.summary)}</div>
                <div style="font-size:12px;color:var(--muted);margin-top:4px;">${escapeHtml(t.reasoning)}</div>
                ${(t.signals_detected || []).length ? `<div style="font-size:11px;color:var(--accent);margin-top:4px;">Signals: ${escapeHtml(t.signals_detected.join(" | "))}</div>` : ""}
              </div>
            `).join("")}
          `;
        }
        if (activeTab === "actions") {
          return (inc.recommended_actions || []).map((a) => `
            <div style="padding:12px 14px;margin-bottom:10px;border-radius:10px;background:#080d18;border:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
              <div style="flex:1;min-width:220px;">
                <div><strong>${escapeHtml(a.action_type)}</strong> &rarr; <code>${escapeHtml(a.target)}</code> ${sevBadge(a.risk_impact === "HIGH" ? "CRITICAL" : a.risk_impact === "MEDIUM" ? "HIGH" : "LOW")}</div>
                <div style="font-size:12px;color:var(--muted);margin-top:3px;">${escapeHtml(a.description)}</div>
                <div style="font-size:11px;color:var(--muted);margin-top:3px;">Status: <strong>${escapeHtml(a.status)}</strong>${a.decided_by ? ` · by ${escapeHtml(a.decided_by)}` : ""}${a.decision_note ? ` · ${escapeHtml(a.decision_note)}` : ""}</div>
              </div>
              <div style="display:flex;gap:6px;flex-wrap:wrap;">
                ${a.status === "PENDING" || a.status === "REVIEW_REQUESTED" ? `
                  <button class="btn btn-sm btn-success inc-act-btn" data-aid="${escapeHtml(a.action_id)}" data-dec="APPROVED">Approve</button>
                  <button class="btn btn-sm btn-danger inc-act-btn" data-aid="${escapeHtml(a.action_id)}" data-dec="REJECTED">Reject</button>
                  <button class="btn btn-sm btn-warn inc-act-btn" data-aid="${escapeHtml(a.action_id)}" data-dec="REVIEW_REQUESTED">Request Review</button>
                ` : `<span class="badge tag-neutral">${escapeHtml(a.status)}</span>`}
              </div>
            </div>
          `).join("");
        }
        const incAudits = audits.filter((a) => a.incident_id === inc.incident_id);
        return incAudits.length
          ? incAudits.map((a) => `<div style="padding:8px 0;border-bottom:1px solid var(--border);font-size:12px;"><strong>${escapeHtml(a.decision)}</strong> by ${escapeHtml(a.actor)} <span style="color:var(--muted);">(${escapeHtml(formatTime(a.timestamp))})</span> — ${escapeHtml(a.note || "")}</div>`).join("")
          : emptyHtml("No audit records for this incident");
      }

      root.innerHTML = `
        <div class="page-header">
          <div class="page-title-wrap">
            <h1>Incident Management</h1>
            <p>Full incident lifecycle, 7-tab evidence workspace, assignment, and analyst notes.</p>
          </div>
          <div class="page-actions">
            ${sel ? `<button class="btn" id="inc-export-md">${icon("download", 15)} Export Incident (.md)</button>` : ""}
          </div>
        </div>

        <div class="split-pane">
          <div class="card" style="max-height:760px;overflow-y:auto;">
            <div class="card-head"><h3 class="card-title">Incidents (${incidents.length})</h3></div>
            ${incidents.length ? incidents.map((inc) => `
              <div class="queue-item ${inc.incident_id === selectedId ? "selected" : ""}" data-id="${escapeHtml(inc.incident_id)}">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:4px;">
                  ${sevBadge(inc.severity)}
                  <span class="badge tag-neutral">${escapeHtml(inc.status)}</span>
                </div>
                <div style="font-weight:600;font-size:13px;">${escapeHtml(inc.title)}</div>
                <div style="font-size:11px;color:var(--muted);margin-top:4px;"><code>${escapeHtml(inc.incident_id)}</code> · Risk ${inc.risk_score}/100 ${simBadge(inc.is_simulated)}</div>
              </div>
            `).join("") : emptyHtml("No incidents")}
          </div>

          <div class="card">
            ${sel ? `
              <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:14px;margin-bottom:16px;">
                <div style="flex:1;min-width:240px;">
                  <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
                    <code>${escapeHtml(sel.incident_id)}</code>
                    ${sevBadge(sel.severity)}
                    ${simBadge(sel.is_simulated)}
                  </div>
                  <h2 style="margin:0 0 6px;font-size:19px;">${escapeHtml(sel.title)}</h2>
                  <div style="font-size:12px;color:var(--muted);">Detected: ${escapeHtml(formatTime(sel.created_at))} · Category: ${escapeHtml(sel.category)}</div>
                  <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;align-items:center;">
                    <select class="select" id="inc-assign-sel" style="width:auto;">
                      ${["Unassigned", "SOC-Analyst", "Lead-Responder", "SecOps-Admin"].map((u) => `<option value="${u}" ${sel.assigned_analyst === u ? "selected" : ""}>Assigned: ${u}</option>`).join("")}
                    </select>
                    <select class="select" id="inc-status-sel" style="width:auto;">
                      ${["ANALYZING", "AWAITING_APPROVAL", "CONTAINED", "MONITORING", "CLOSED"].map((st) => `<option value="${st}" ${sel.status === st ? "selected" : ""}>Status: ${st}</option>`).join("")}
                    </select>
                  </div>
                </div>
                ${renderRiskGauge(sel.risk_score, sel.severity)}
              </div>

              <div class="tab-bar">
                ${[
                  ["overview", "1. Overview"],
                  ["evidence", "2. Evidence"],
                  ["timeline", "3. Timeline"],
                  ["alerts", "4. Related Alerts"],
                  ["ai", "5. AI Investigation"],
                  ["actions", "6. Response Actions"],
                  ["audit", "7. Audit History"],
                ].map(([k, label]) => `<button class="tab-pill ${activeTab === k ? "active" : ""}" data-tab="${k}">${label}</button>`).join("")}
              </div>

              <div id="inc-tab-body">${renderDetailTab(sel)}</div>
            ` : emptyHtml("No incident selected")}
          </div>
        </div>
      `;

      root.querySelectorAll(".queue-item").forEach((el) => {
        el.addEventListener("click", () => { selectedId = el.getAttribute("data-id"); load(); });
      });
      root.querySelectorAll(".tab-pill").forEach((btn) => {
        btn.addEventListener("click", () => { activeTab = btn.getAttribute("data-tab"); load(); });
      });
      root.querySelector("#inc-assign-sel")?.addEventListener("change", async (e) => {
        try {
          await api(`/api/incidents/${sel.incident_id}/update`, { method: "POST", body: JSON.stringify({ assigned_analyst: e.target.value }) });
          toast(`Assigned to ${e.target.value}`);
          load();
        } catch (err) { toast(err.message, "error"); }
      });
      root.querySelector("#inc-status-sel")?.addEventListener("change", async (e) => {
        try {
          await api(`/api/incidents/${sel.incident_id}/update`, { method: "POST", body: JSON.stringify({ status: e.target.value }) });
          toast(`Status updated to ${e.target.value}`);
          load();
        } catch (err) { toast(err.message, "error"); }
      });
      root.querySelector("#inc-note-save")?.addEventListener("click", async () => {
        const note = root.querySelector("#inc-note-input").value.trim();
        if (!note) return;
        try {
          await api(`/api/incidents/${sel.incident_id}/update`, { method: "POST", body: JSON.stringify({ note }) });
          toast("Analyst note recorded");
          load();
        } catch (err) { toast(err.message, "error"); }
      });
      root.querySelectorAll(".inc-act-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const aid = btn.getAttribute("data-aid");
          const dec = btn.getAttribute("data-dec");
          try {
            await api(`/api/incidents/${sel.incident_id}/actions/${aid}/decision`, {
              method: "POST",
              body: JSON.stringify({ decision: dec, note: `${dec} from Incident Management` }),
            });
            toast(`Action ${dec}`);
            load();
          } catch (err) { toast(err.message, "error"); }
        });
      });
      root.querySelector("#inc-export-md")?.addEventListener("click", async () => {
        try {
          const rpt = await api("/api/reports/generate", { method: "POST", body: JSON.stringify({ report_type: "incident", incident_id: sel.incident_id }) });
          downloadTextFile(`${sel.incident_id}_report.md`, rpt.markdown);
        } catch (err) { toast(err.message, "error"); }
      });
    } catch (err) {
      root.innerHTML = errorHtml(err);
    }
  }

  await load();
}

export async function renderInvestigations(root, navigate) {
  let memCat = "";

  async function load() {
    root.innerHTML = loadingHtml("Loading Autonomous Investigation Workspace & Agent Memory...");
    try {
      const [invRes, memRes, incRes] = await Promise.all([
        api("/api/investigations"),
        api(`/api/memory?category=${encodeURIComponent(memCat)}`),
        api("/api/incidents"),
      ]);
      const invs = invRes.investigations || [];
      const mems = memRes.memories || [];
      const incidents = incRes.incidents || [];

      root.innerHTML = `
        <div class="page-header">
          <div class="page-title-wrap">
            <h1>Investigation Workspace &amp; Agent Memory</h1>
            <p>Event-driven autonomous investigations, checkpoints, agent conflict checks, and structured memory tiers.</p>
          </div>
          <div class="page-actions">
            <select class="select" id="trig-inc-sel" style="width:auto;">
              ${incidents.map((i) => `<option value="${escapeHtml(i.incident_id)}">${escapeHtml(i.incident_id)} — ${escapeHtml(i.title.slice(0, 36))}</option>`).join("")}
            </select>
            <button class="btn btn-primary" id="trig-inv-btn">${icon("microscope", 15)} Launch New Investigation</button>
          </div>
        </div>

        <div class="card" style="margin-bottom:16px;">
          <div class="card-head"><h3 class="card-title">Autonomous Investigations (${invs.length})</h3></div>
          ${invs.length ? invs.map((inv) => `
            <div style="padding:14px;margin-bottom:10px;border-radius:10px;background:#080d18;border:1px solid var(--border);">
              <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:6px;">
                <div>
                  <code>${escapeHtml(inv.investigation_id)}</code>
                  <span class="badge tag-ai">${escapeHtml(inv.status)}</span>
                  <span class="badge tag-neutral">Checkpoint: ${escapeHtml(inv.checkpoint_step)}</span>
                  <span class="badge tag-neutral">Conf: ${Math.round((inv.confidence || 0) * 100)}%</span>
                  ${simBadge(inv.is_simulated)}
                </div>
                <div style="display:flex;gap:6px;">
                  ${inv.incident_id ? `<button class="btn btn-sm inv-open-inc" data-id="${escapeHtml(inv.incident_id)}">Incident ${escapeHtml(inv.incident_id)}</button>` : ""}
                  <button class="btn btn-sm inv-retry" data-id="${escapeHtml(inv.investigation_id)}">Re-Run</button>
                  <button class="btn btn-sm btn-danger inv-cancel" data-id="${escapeHtml(inv.investigation_id)}">Cancel</button>
                </div>
              </div>
              <div style="font-weight:600;margin-bottom:6px;">Objective: ${escapeHtml(inv.objective)}</div>
              <div style="font-size:12px;color:var(--muted);margin-bottom:6px;">Agents Involved: ${escapeHtml((inv.agents_involved || []).join(", "))}</div>
              ${(inv.conflicts || []).length ? `<div class="notice-banner warn" style="margin:6px 0;"><span><strong>Conflicts Detected:</strong> ${escapeHtml(inv.conflicts.join(" | "))}</span></div>` : ""}
              ${(inv.unresolved_questions || []).length ? `<div style="font-size:12px;color:var(--warning);margin-bottom:6px;"><strong>Unresolved Questions:</strong> ${escapeHtml(inv.unresolved_questions.join(" | "))}</div>` : ""}
              <div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:6px;">
                ${(inv.task_history || []).map((t) => `<span class="badge tag-neutral">${escapeHtml(t.agent)}: ${escapeHtml(t.status)} (${t.duration_ms}ms)</span>`).join("")}
              </div>
            </div>
          `).join("") : emptyHtml("No investigations recorded yet")}
        </div>

        <div class="grid-2">
          <div class="card">
            <div class="card-head">
              <div>
                <h3 class="card-title">Structured Agent Memory (${mems.length})</h3>
                <div class="card-subtitle">Working (active context), Episodic (case history), Knowledge (verified policies)</div>
              </div>
              <select class="select" id="mem-cat-sel" style="width:auto;">
                <option value="" ${memCat === "" ? "selected" : ""}>All Categories</option>
                <option value="WORKING" ${memCat === "WORKING" ? "selected" : ""}>WORKING</option>
                <option value="EPISODIC" ${memCat === "EPISODIC" ? "selected" : ""}>EPISODIC</option>
                <option value="KNOWLEDGE" ${memCat === "KNOWLEDGE" ? "selected" : ""}>KNOWLEDGE</option>
              </select>
            </div>
            <div style="max-height:360px;overflow-y:auto;display:grid;gap:8px;">
              ${mems.map((m) => `
                <div style="padding:10px 12px;border-radius:10px;background:#080d18;border:1px solid var(--border);">
                  <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
                    <span class="badge ${m.category === "KNOWLEDGE" ? "sev-LOW" : m.category === "EPISODIC" ? "tag-ai" : "tag-sim"}">${escapeHtml(m.category)}</span>
                    <span style="font-size:11px;color:var(--muted);">Retention: ${m.retention_days}d · ${m.verified ? "Verified" : "Unverified AI"}</span>
                  </div>
                  <div style="font-weight:600;font-size:13px;margin-top:4px;">${escapeHtml(m.title)}</div>
                  <div style="font-size:12px;color:var(--muted);margin-top:3px;">${escapeHtml(m.content)}</div>
                </div>
              `).join("")}
            </div>
          </div>

          <div class="card">
            <div class="card-head"><h3 class="card-title">Add Verified Knowledge Memory Policy</h3></div>
            <div style="display:grid;gap:10px;">
              <div><label class="field-label">Policy / Procedure Title</label><input class="input" id="mem-title" placeholder="e.g., Finance DB Off-Hours SSH Policy" /></div>
              <div><label class="field-label">Rule / Investigation Guidance</label><textarea class="textarea" id="mem-content" placeholder="Enter verified SOC investigation procedure or baseline rule..."></textarea></div>
              <button class="btn btn-primary" id="mem-add-btn">Save Knowledge Memory</button>
            </div>
          </div>
        </div>
      `;

      root.querySelector("#mem-cat-sel")?.addEventListener("change", (e) => { memCat = e.target.value; load(); });
      root.querySelector("#trig-inv-btn")?.addEventListener("click", async () => {
        const incId = root.querySelector("#trig-inc-sel")?.value;
        if (!incId) return toast("No incident available to investigate", "error");
        try {
          const res = await api("/api/investigations/trigger", { method: "POST", body: JSON.stringify({ incident_id: incId, objective: `Re-evaluate ${incId}` }) });
          toast(`Investigation ${res.investigation.investigation_id} completed`);
          load();
        } catch (err) { toast(err.message, "error"); }
      });
      root.querySelectorAll(".inv-open-inc").forEach((b) => b.addEventListener("click", () => navigate("incidents", { id: b.getAttribute("data-id") })));
      root.querySelectorAll(".inv-retry").forEach((b) => b.addEventListener("click", async () => {
        try { await api(`/api/investigations/${b.getAttribute("data-id")}/retry`, { method: "POST", body: JSON.stringify({}) }); toast("Investigation re-executed"); load(); }
        catch (err) { toast(err.message, "error"); }
      }));
      root.querySelectorAll(".inv-cancel").forEach((b) => b.addEventListener("click", async () => {
        try { await api(`/api/investigations/${b.getAttribute("data-id")}/cancel`, { method: "POST", body: JSON.stringify({}) }); toast("Investigation cancelled"); load(); }
        catch (err) { toast(err.message, "error"); }
      }));
      root.querySelector("#mem-add-btn")?.addEventListener("click", async () => {
        try {
          await api("/api/memory", {
            method: "POST",
            body: JSON.stringify({ category: "KNOWLEDGE", title: root.querySelector("#mem-title").value, content: root.querySelector("#mem-content").value, verified: true }),
          });
          toast("Knowledge memory added");
          load();
        } catch (err) { toast(err.message, "error"); }
      });
    } catch (err) {
      root.innerHTML = errorHtml(err);
    }
  }

  await load();
}

export async function renderApprovals(root, navigate) {
  root.innerHTML = loadingHtml("Loading Human-in-the-Loop Approval Center...");
  try {
    const data = await api("/api/approvals");
    const approvals = data.approvals || [];

    root.innerHTML = `
      <div class="page-header">
        <div class="page-title-wrap">
          <h1>Human-in-the-Loop Approval Center</h1>
          <p>Mandatory governance gate for BLOCK_IP, QUARANTINE_HOST, REVOKE_SESSION, BLOCK_DOMAIN, and PATCH_ADVISORY.</p>
        </div>
        <span class="badge sev-HIGH">Policy: Never Bypass Analyst Sign-Off</span>
      </div>

      <div class="notice-banner warn">
        <span><strong>Execution Safeguard:</strong> In this local prototype, approved defensive actions execute in <strong>SIMULATED_GATE</strong> mode and record immutable audit entries without altering real host firewalls.</span>
      </div>

      <div class="card">
        ${approvals.length ? approvals.map((a) => `
          <div style="padding:14px;margin-bottom:10px;border-radius:10px;background:#080d18;border:1px solid var(--border);">
            <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:10px;">
              <div style="flex:1;min-width:260px;">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:5px;">
                  <strong>${escapeHtml(a.action_type)}</strong> &rarr; <code>${escapeHtml(a.target)}</code>
                  ${sevBadge(a.risk_impact === "HIGH" ? "CRITICAL" : a.risk_impact === "MEDIUM" ? "HIGH" : "LOW")}
                  <span class="badge ${a.status === "APPROVED" ? "sev-LOW" : a.status === "REJECTED" ? "sev-CRITICAL" : "tag-ai"}">${escapeHtml(a.status)}</span>
                  ${simBadge(a.is_simulated)}
                </div>
                <div style="font-size:13px;margin-bottom:4px;">${escapeHtml(a.description)}</div>
                <div style="font-size:12px;color:var(--muted);">
                  Incident: <a href="#/incidents/${escapeHtml(a.incident_id)}">${escapeHtml(a.incident_id)}</a> (${escapeHtml(a.incident_title)}) ·
                  Requesting Agent: <strong>${escapeHtml(a.requesting_agent || "IncidentResponseAgent")}</strong> ·
                  Evidence: ${(a.evidence_refs || []).map((r) => `<code>${escapeHtml(r)}</code>`).join(", ") || "Correlated telemetry"}
                </div>
                ${a.decided_by ? `<div style="font-size:11px;color:var(--success);margin-top:4px;">Decision: ${escapeHtml(a.status)} by ${escapeHtml(a.decided_by)} (${escapeHtml(formatTime(a.decided_at))}) — ${escapeHtml(a.decision_note || "")}</div>` : ""}
              </div>
              <div style="display:flex;flex-direction:column;gap:6px;min-width:230px;">
                ${a.status === "PENDING" || a.status === "REVIEW_REQUESTED" ? `
                  <input class="input app-note" data-aid="${escapeHtml(a.action_id)}" placeholder="Analyst rationale / comment..." />
                  <div style="display:flex;gap:6px;">
                    <button class="btn btn-sm btn-success app-dec-btn" data-inc="${escapeHtml(a.incident_id)}" data-aid="${escapeHtml(a.action_id)}" data-dec="APPROVED">Approve</button>
                    <button class="btn btn-sm btn-danger app-dec-btn" data-inc="${escapeHtml(a.incident_id)}" data-aid="${escapeHtml(a.action_id)}" data-dec="REJECTED">Reject</button>
                    <button class="btn btn-sm btn-warn app-dec-btn" data-inc="${escapeHtml(a.incident_id)}" data-aid="${escapeHtml(a.action_id)}" data-dec="REVIEW_REQUESTED">Review</button>
                  </div>
                ` : `<button class="btn btn-sm app-goto-inc" data-inc="${escapeHtml(a.incident_id)}">Inspect Incident</button>`}
              </div>
            </div>
          </div>
        `).join("") : emptyHtml("No defensive actions staged yet")}
      </div>
    `;

    root.querySelectorAll(".app-dec-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const incId = btn.getAttribute("data-inc");
        const aid = btn.getAttribute("data-aid");
        const dec = btn.getAttribute("data-dec");
        const noteEl = root.querySelector(`.app-note[data-aid="${aid}"]`);
        try {
          await api(`/api/incidents/${incId}/actions/${aid}/decision`, {
            method: "POST",
            body: JSON.stringify({ decision: dec, note: noteEl ? noteEl.value : "" }),
          });
          toast(`Action ${aid} marked ${dec}`);
          renderApprovals(root, navigate);
        } catch (err) { toast(err.message, "error"); }
      });
    });
    root.querySelectorAll(".app-goto-inc").forEach((b) => {
      b.addEventListener("click", () => navigate("incidents", { id: b.getAttribute("data-inc") }));
    });
  } catch (err) {
    root.innerHTML = errorHtml(err);
  }
}

export async function renderMitreExplorer(root, navigate) {
  root.innerHTML = loadingHtml("Loading MITRE ATT&CK Explorer...");
  try {
    const data = await api("/api/mitre");
    const techs = data.techniques || [];
    let selectedTid = techs[0]?.technique_id || "";
    let tacticFilter = "ALL";
    const tactics = ["ALL", ...new Set(techs.map((t) => t.tactic))];

    function draw() {
      const visible = tacticFilter === "ALL" ? techs : techs.filter((t) => t.tactic === tacticFilter);
      const sel = visible.find((t) => t.technique_id === selectedTid) || visible[0];
      if (sel) selectedTid = sel.technique_id;

      root.innerHTML = `
        <div class="page-header">
          <div class="page-title-wrap">
            <h1>MITRE ATT&amp;CK Explorer</h1>
            <p>Interactive tactics, techniques, sub-techniques, detection coverage, and linked incident evidence.</p>
          </div>
          <select class="select" id="mitre-tactic-sel" style="width:auto;">
            ${tactics.map((tac) => `<option value="${escapeHtml(tac)}" ${tacticFilter === tac ? "selected" : ""}>Tactic: ${escapeHtml(tac)}</option>`).join("")}
          </select>
        </div>

        <div class="notice-banner warn">${escapeHtml(data.disclaimer)}</div>

        <div class="split-pane">
          <div class="card" style="max-height:640px;overflow-y:auto;">
            <div class="card-head"><h3 class="card-title">Techniques (${visible.length})</h3></div>
            ${visible.map((t) => `
              <div class="queue-item ${t.technique_id === selectedTid ? "selected" : ""}" data-tid="${escapeHtml(t.technique_id)}">
                <div style="display:flex;justify-content:space-between;align-items:center;">
                  <code>${escapeHtml(t.technique_id)}</code>
                  <span class="badge ${t.observed_count > 0 ? "sev-HIGH" : "tag-neutral"}">${t.observed_count} hit(s)</span>
                </div>
                <div style="font-weight:600;margin-top:4px;">${escapeHtml(t.name)}</div>
                <div style="font-size:11px;color:var(--muted);">${escapeHtml(t.tactic)}${t.is_subtechnique ? " · Sub-technique" : ""}</div>
              </div>
            `).join("")}
          </div>

          <div class="card">
            ${sel ? `
              <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;">
                <div>
                  <code>${escapeHtml(sel.technique_id)}</code> · <span class="badge tag-ai">${escapeHtml(sel.tactic)}</span>
                  <h2 style="margin:6px 0 0;">${escapeHtml(sel.name)}</h2>
                </div>
                <a class="btn btn-sm" href="${escapeHtml(sel.reference_url)}" target="_blank" rel="noopener noreferrer">Official MITRE Reference</a>
              </div>
              <p>${escapeHtml(sel.description)}</p>
              <div style="padding:10px 12px;border-radius:10px;background:#080d18;border:1px solid var(--border);margin-bottom:14px;font-size:12px;">
                <strong>Detection Rule Coverage:</strong> ${escapeHtml(sel.detection_rule)}
              </div>
              <h3 class="card-title" style="margin-bottom:8px;">Related Incidents &amp; Supporting Evidence (${sel.related_incidents.length})</h3>
              ${sel.related_incidents.length ? sel.related_incidents.map((ri) => `
                <div class="queue-item mitre-inc-row" data-id="${escapeHtml(ri.incident_id)}">
                  <div style="display:flex;justify-content:space-between;">
                    <strong><code>${escapeHtml(ri.incident_id)}</code> — ${escapeHtml(ri.title)}</strong>
                    ${sevBadge(ri.severity)}
                  </div>
                  <div style="font-size:12px;color:var(--muted);margin-top:4px;">Evidence: ${escapeHtml(ri.evidence)} (Confidence ${Math.round(ri.confidence * 100)}%)</div>
                </div>
              `).join("") : emptyHtml("No incidents mapped to this technique yet")}
            ` : emptyHtml("Select a MITRE technique")}
          </div>
        </div>
      `;

      root.querySelector("#mitre-tactic-sel")?.addEventListener("change", (e) => { tacticFilter = e.target.value; draw(); });
      root.querySelectorAll(".queue-item[data-tid]").forEach((el) => {
        el.addEventListener("click", () => { selectedTid = el.getAttribute("data-tid"); draw(); });
      });
      root.querySelectorAll(".mitre-inc-row").forEach((el) => {
        el.addEventListener("click", () => navigate("incidents", { id: el.getAttribute("data-id") }));
      });
    }

    draw();
  } catch (err) {
    root.innerHTML = errorHtml(err);
  }
}

export async function renderAnalytics(root) {
  root.innerHTML = loadingHtml("Loading Security Analytics, Agent Evaluation & Observability...");
  try {
    const [evalData, traceRes, overview] = await Promise.all([
      api("/api/evaluation/metrics"),
      api("/api/observability/traces"),
      api("/api/soc/overview"),
    ]);
    const traces = traceRes.traces || [];
    const c = overview.charts;

    root.innerHTML = `
      <div class="page-header">
        <div class="page-title-wrap">
          <h1>Security Analytics, Evaluation &amp; Observability</h1>
          <p>Agent performance evaluation metrics, trace IDs, retry telemetry, and detection distribution analytics.</p>
        </div>
        <span class="badge tag-neutral">Grafana Compatible: grafana/cybershield_dashboard.json</span>
      </div>

      <div class="notice-banner">${escapeHtml(evalData.note)}</div>

      <div class="kpi-grid">
        <div class="kpi-card"><div class="kpi-top"><span>Task Success Rate</span></div><div class="kpi-value" style="color:var(--success);">${evalData.task_success_rate_pct}%</div><div class="kpi-sub">${evalData.total_traces} total spans</div></div>
        <div class="kpi-card"><div class="kpi-top"><span>Investigation Completion</span></div><div class="kpi-value">${evalData.investigation_completion_pct}%</div><div class="kpi-sub">Orchestrator runs finished</div></div>
        <div class="kpi-card"><div class="kpi-top"><span>Avg Execution Duration</span></div><div class="kpi-value" style="color:var(--accent);">${evalData.avg_execution_duration_ms} ms</div><div class="kpi-sub">Tool failures: ${evalData.tool_failure_rate_pct}% · Retries: ${evalData.retry_count}</div></div>
        <div class="kpi-card"><div class="kpi-top"><span>Analyst Acceptance Rate</span></div><div class="kpi-value">${evalData.analyst_acceptance_rate_pct !== null ? evalData.analyst_acceptance_rate_pct + "%" : "N/A"}</div><div class="kpi-sub">${evalData.decided_actions_count} decided · ${evalData.false_positives_filtered_total} FP filtered</div></div>
      </div>

      <div class="grid-2" style="margin-bottom:16px;">
        <div class="card">
          <div class="card-head"><h3 class="card-title">Agent Execution Count Distribution</h3></div>
          ${renderHorizontalBarChart(c.agent_activity_distribution)}
        </div>
        <div class="card">
          <div class="card-head"><h3 class="card-title">Incident Resolution Breakdown</h3></div>
          ${renderDonutChart(c.incident_resolution)}
        </div>
      </div>

      <div class="card">
        <div class="card-head"><h3 class="card-title">Agent Observability Execution Traces (${traces.length})</h3><span class="card-subtitle">Unique trace IDs, tool calls, provider &amp; retries (no private chain-of-thought)</span></div>
        ${traces.length ? `
          <div class="table-wrap">
            <table>
              <thead><tr><th>Trace ID</th><th>Agent</th><th>Task Summary</th><th>Tool Calls</th><th>Provider</th><th>Duration</th><th>Retries</th><th>Status</th></tr></thead>
              <tbody>
                ${traces.slice(0, 40).map((t) => `
                  <tr>
                    <td><code>${escapeHtml(t.trace_id)}</code></td>
                    <td><strong>${escapeHtml(t.agent_name)}</strong></td>
                    <td style="font-size:12px;">${escapeHtml(t.task_name)}</td>
                    <td style="font-size:11px;">${(t.tool_calls || []).map((cName) => `<code>${escapeHtml(cName)}</code>`).join(", ") || "—"}</td>
                    <td><span class="badge tag-neutral">${escapeHtml(t.provider)}</span></td>
                    <td>${t.duration_ms} ms</td>
                    <td>${t.retries}</td>
                    <td><span class="badge ${t.error ? "sev-CRITICAL" : "sev-LOW"}">${escapeHtml(t.status)}</span></td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        ` : emptyHtml("No execution traces recorded yet")}
      </div>
    `;
    attachChartTooltips(root);
  } catch (err) {
    root.innerHTML = errorHtml(err);
  }
}

export async function renderReports(root) {
  root.innerHTML = loadingHtml("Loading Reports & Compliance Center...");
  try {
    const typesRes = await api("/api/reports/types");
    const rTypes = typesRes.report_types || [];
    let currentReport = null;

    root.innerHTML = `
      <div class="page-header">
        <div class="page-title-wrap">
          <h1>Reports &amp; Compliance</h1>
          <p>Generate executive, incident, vulnerability, phishing, agent performance, and audit reports.</p>
        </div>
        <div class="page-actions">
          <button class="btn" id="rpt-print-btn" disabled>Print / Save PDF</button>
          <button class="btn btn-primary" id="rpt-dl-btn" disabled>${icon("download", 15)} Export Markdown</button>
        </div>
      </div>

      <div class="card" style="margin-bottom:16px;">
        <div class="grid-3" style="gap:10px;align-items:end;">
          <div>
            <label class="field-label">Report Type</label>
            <select class="select" id="rpt-type">
              ${rTypes.map((r) => `<option value="${escapeHtml(r.id)}">${escapeHtml(r.name)}</option>`).join("")}
            </select>
          </div>
          <div>
            <label class="field-label">Severity Filter</label>
            <select class="select" id="rpt-sev">
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
          </div>
          <div>
            <button class="btn btn-primary" id="rpt-gen-btn" style="width:100%;">Generate Report Preview</button>
          </div>
        </div>
      </div>

      <div class="card" id="rpt-preview">${emptyHtml("Select a report type and click Generate Report Preview")}</div>
    `;

    root.querySelector("#rpt-gen-btn")?.addEventListener("click", async () => {
      try {
        const rpt = await api("/api/reports/generate", {
          method: "POST",
          body: JSON.stringify({
            report_type: root.querySelector("#rpt-type").value,
            severity: root.querySelector("#rpt-sev").value,
          }),
        });
        currentReport = rpt;
        root.querySelector("#rpt-dl-btn").disabled = false;
        root.querySelector("#rpt-print-btn").disabled = false;
        root.querySelector("#rpt-preview").innerHTML = `
          <div class="card-head">
            <div>
              <h2 style="margin:0;">${escapeHtml(rpt.title)}</h2>
              <div class="card-subtitle">Report ID: <code>${escapeHtml(rpt.report_id)}</code> · Generated: ${escapeHtml(formatTime(rpt.generated_at))}</div>
            </div>
            <span class="badge tag-sim">Provenance Verified</span>
          </div>
          <div class="notice-banner warn">${escapeHtml(rpt.data_provenance)}</div>
          <div class="grid-3" style="margin-bottom:14px;">
            <div style="padding:12px;border-radius:10px;background:#080d18;border:1px solid var(--border);">
              <strong style="color:var(--success);">Observed Facts</strong>
              <ul style="font-size:12px;padding-left:18px;margin:6px 0 0;">${rpt.observed_facts.map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ul>
            </div>
            <div style="padding:12px;border-radius:10px;background:#080d18;border:1px solid var(--border);">
              <strong style="color:var(--accent);">Analyst Conclusions</strong>
              <ul style="font-size:12px;padding-left:18px;margin:6px 0 0;">${rpt.analyst_conclusions.map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ul>
            </div>
            <div style="padding:12px;border-radius:10px;background:#080d18;border:1px solid var(--border);">
              <strong style="color:var(--ai-purple);">AI Interpretations</strong>
              <ul style="font-size:12px;padding-left:18px;margin:6px 0 0;">${rpt.ai_interpretations.map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ul>
            </div>
          </div>
          ${(rpt.sections || []).map((s) => `
            <div style="margin-bottom:12px;">
              <h3 class="card-title">${escapeHtml(s.heading)}</h3>
              <ul style="font-size:13px;color:var(--muted);padding-left:18px;margin:6px 0 0;">${s.items.map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ul>
            </div>
          `).join("")}
        `;
        toast(`Generated ${rpt.title}`);
      } catch (err) { toast(err.message, "error"); }
    });

    root.querySelector("#rpt-dl-btn")?.addEventListener("click", () => {
      if (currentReport) downloadTextFile(`${currentReport.report_id}.md`, currentReport.markdown);
    });
    root.querySelector("#rpt-print-btn")?.addEventListener("click", () => window.print());
  } catch (err) {
    root.innerHTML = errorHtml(err);
  }
}

export async function renderAuditLogs(root) {
  root.innerHTML = loadingHtml("Loading Immutable Governance & Audit Logs...");
  try {
    const data = await api("/api/audit");
    const logs = data.audit_logs || [];
    let q = "";

    function drawTable() {
      const filtered = q
        ? logs.filter((l) => JSON.stringify(l).toLowerCase().includes(q.toLowerCase()))
        : logs;
      const tbody = root.querySelector("#audit-tbody");
      if (!tbody) return;
      tbody.innerHTML = filtered.length
        ? filtered.map((l) => `
          <tr>
            <td><code>${escapeHtml(l.audit_id)}</code></td>
            <td style="font-size:12px;color:var(--muted);white-space:nowrap;">${escapeHtml(formatTime(l.timestamp))}</td>
            <td><span class="badge ${l.decision.includes("REJECT") ? "sev-CRITICAL" : l.decision.includes("APPROV") ? "sev-LOW" : "tag-ai"}">${escapeHtml(l.decision)}</span></td>
            <td><strong>${escapeHtml(l.actor)}</strong></td>
            <td><code>${escapeHtml(l.incident_id)}</code></td>
            <td><code>${escapeHtml(l.action_id || "—")}</code></td>
            <td style="font-size:12px;color:var(--muted);">${escapeHtml(l.note || "")}</td>
          </tr>
        `).join("")
        : `<tr><td colspan="7">${emptyHtml("No audit records match your search")}</td></tr>`;
    }

    root.innerHTML = `
      <div class="page-header">
        <div class="page-title-wrap">
          <h1>Audit &amp; Compliance Logs</h1>
          <p>Immutable chronological record of incidents, HITL decisions, investigations, tool calls, and system changes.</p>
        </div>
        <div class="page-actions">
          <input class="input" id="audit-search" style="width:240px;" placeholder="Filter actor, decision, ID..." />
          <button class="btn btn-primary" id="audit-export-btn">${icon("download", 15)} Export JSON</button>
        </div>
      </div>

      <div class="card">
        <div class="table-wrap">
          <table>
            <thead><tr><th>Audit ID</th><th>Timestamp</th><th>Event / Decision</th><th>Actor</th><th>Target / Incident</th><th>Action Ref</th><th>Details</th></tr></thead>
            <tbody id="audit-tbody"></tbody>
          </table>
        </div>
      </div>
    `;
    drawTable();
    root.querySelector("#audit-search")?.addEventListener("input", (e) => { q = e.target.value; drawTable(); });
    root.querySelector("#audit-export-btn")?.addEventListener("click", () => {
      downloadTextFile("cybershield_audit_logs.json", JSON.stringify(logs, null, 2), "application/json");
    });
  } catch (err) {
    root.innerHTML = errorHtml(err);
  }
}

export async function renderSettings(root) {
  root.innerHTML = loadingHtml("Loading Settings & System Health...");
  try {
    const [cfg, scenariosRes] = await Promise.all([api("/api/settings"), api("/api/scenarios")]);
    const rt = cfg.runtime_settings || {};
    const scenarios = scenariosRes.scenarios || [];

    root.innerHTML = `
      <div class="page-header">
        <div class="page-title-wrap">
          <h1>Settings &amp; System Health</h1>
          <p>Runtime configuration, AI provider integration status, RBAC roles, and isolated attack simulation lab.</p>
        </div>
        <span class="badge tag-neutral">API Secrets Masked (Never Exposed)</span>
      </div>

      <div class="grid-2" style="margin-bottom:16px;">
        <div class="card">
          <div class="card-head"><h3 class="card-title">System &amp; Integration Health</h3></div>
          <div style="font-size:13px;margin-bottom:12px;">
            <div><strong>Service:</strong> ${escapeHtml(cfg.application.service)} (${escapeHtml(cfg.application.host)}:${cfg.application.port})</div>
            <div><strong>SQLite Store:</strong> <code>${escapeHtml(cfg.application.database_path)}</code></div>
            <div><strong>Orchestrator:</strong> <code>${escapeHtml(cfg.ai_provider.orchestrator_engine)}</code></div>
            <div><strong>AI Reasoning Mode:</strong> <code>${escapeHtml(cfg.ai_provider.gemini_mode)}</code> (${escapeHtml(cfg.ai_provider.gemini_model)})</div>
            <div><strong>Gemini API Key Configured:</strong> ${cfg.ai_provider.gemini_api_configured ? "Yes (Masked)" : "No (Using Local Fallback)"}</div>
          </div>
          ${(cfg.integrations || []).map((i) => `
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;padding:8px 0;border-top:1px solid var(--border);font-size:12px;">
              <span>${escapeHtml(i.name)}</span>
              <span class="badge ${i.configured ? "sev-LOW" : "tag-neutral"}">${escapeHtml(i.status)}</span>
            </div>
          `).join("")}
        </div>

        <div class="card">
          <div class="card-head"><h3 class="card-title">Runtime Policy Configuration (ADMIN Role Required)</h3></div>
          <div style="display:grid;gap:10px;">
            <div><label class="field-label">Environment Label</label><input class="input" id="set-env" value="${escapeHtml(rt.environment || "")}" /></div>
            <div><label class="field-label">Rate Limit (Requests / Min)</label><input class="input" type="number" id="set-rl" value="${escapeHtml(rt.rate_limit_rpm || "120")}" /></div>
            <div><label class="field-label">Memory Retention Days</label><input class="input" type="number" id="set-ret" value="${escapeHtml(rt.memory_retention_days || "30")}" /></div>
            <div>
              <label class="field-label">Log Level</label>
              <select class="select" id="set-log">
                ${["DEBUG", "INFO", "WARNING", "ERROR"].map((l) => `<option value="${l}" ${rt.log_level === l ? "selected" : ""}>${l}</option>`).join("")}
              </select>
            </div>
            <button class="btn btn-primary" id="set-save-btn">Save Runtime Settings</button>
          </div>
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-head"><h3 class="card-title">Role-Based Access Control (RBAC) Matrix</h3></div>
          ${(cfg.roles || []).map((r) => `
            <div style="padding:10px 0;border-bottom:1px solid var(--border);font-size:13px;">
              <span class="badge tag-ai">${escapeHtml(r.role)}</span>
              <div style="color:var(--muted);font-size:12px;margin-top:4px;">${escapeHtml(r.permissions)}</div>
            </div>
          `).join("")}
        </div>

        <div class="card">
          <div class="card-head"><h3 class="card-title">Attack Scenario Simulation Lab (Synthetic Telemetry)</h3><span class="badge tag-sim">SAFE</span></div>
          ${scenarios.map((s) => `
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;padding:8px 0;border-bottom:1px solid var(--border);">
              <div>
                <div style="font-size:13px;font-weight:600;">${escapeHtml(s.name)}</div>
                <div style="font-size:11px;color:var(--muted);">${escapeHtml(s.description)}</div>
              </div>
              <button class="btn btn-sm set-sim-btn" data-sid="${escapeHtml(s.scenario_id)}">Simulate</button>
            </div>
          `).join("")}
        </div>
      </div>
    `;

    root.querySelector("#set-save-btn")?.addEventListener("click", async () => {
      try {
        await api("/api/settings", {
          method: "POST",
          body: JSON.stringify({
            environment: root.querySelector("#set-env").value,
            rate_limit_rpm: root.querySelector("#set-rl").value,
            memory_retention_days: root.querySelector("#set-ret").value,
            log_level: root.querySelector("#set-log").value,
          }),
        });
        toast("Settings updated (recorded in audit log)");
      } catch (err) { toast(err.message, "error"); }
    });
    root.querySelectorAll(".set-sim-btn").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          const inc = await api("/api/simulate", { method: "POST", body: JSON.stringify({ scenario_id: b.getAttribute("data-sid") }) });
          toast(`Simulated ${inc.incident_id} (${inc.severity})`);
        } catch (err) { toast(err.message, "error"); }
      });
    });
  } catch (err) {
    root.innerHTML = errorHtml(err);
  }
}
