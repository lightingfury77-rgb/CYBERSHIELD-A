import {
  api,
  emptyHtml,
  errorHtml,
  escapeHtml,
  formatTime,
  loadingHtml,
  sevBadge,
  simBadge,
  toast,
} from "../api.js";
import { icon } from "../icons.js";

const SUGGESTED_PROMPTS = [
  "Investigate today's critical alerts",
  "Summarize active incidents",
  "Explain why the latest alert is classified as high risk",
  "Investigate IP 185.220.101.45",
  "Find unresolved investigations",
  "Show the health of all AI agents",
  "Prepare a defensive response recommendation",
  "Explain the current security posture",
];

export async function renderCopilot(root, navigate) {
  root.innerHTML = loadingHtml("Connecting CYBERSHIELD INTELLIGENCE COPILOT...");
  try {
    const [histData, toolsData] = await Promise.all([
      api("/api/copilot/history"),
      api("/api/tools"),
    ]);
    let messages = histData.messages || [];
    const tools = toolsData.tools || [];
    const executions = toolsData.executions || [];

    function renderChat() {
      const stream = root.querySelector("#copilot-stream");
      if (!stream) return;
      if (!messages.length) {
        stream.innerHTML = emptyHtml(
          "CYBERSHIELD INTELLIGENCE COPILOT Ready",
          "Ask a question or pick a suggested SOC workflow prompt below. All answers cite persisted telemetry and tool outputs."
        );
        return;
      }
      stream.innerHTML = messages.map((m) => {
        const meta = m.metadata || {};
        const refs = (meta.references || []).map((r) => `<code>${escapeHtml(r)}</code>`).join(" ");
        const tcs = (meta.tool_calls || []).map((t) => `<span class="badge tag-neutral">${escapeHtml(t.tool)} (${t.duration_ms}ms)</span>`).join(" ");
        return `
          <div class="chat-msg ${m.role === "user" ? "user" : "assistant"}">
            <div style="font-size:11px;color:var(--muted);margin-bottom:4px;">
              <strong>${m.role === "user" ? "SOC Analyst" : "CYBERSHIELD INTELLIGENCE COPILOT"}</strong>
              ${meta.workflow ? ` · <span class="badge tag-ai">${escapeHtml(meta.workflow)}</span>` : ""}
              ${meta.llm_mode ? ` · <span>${escapeHtml(meta.llm_mode)}</span>` : ""}
            </div>
            <div>${escapeHtml(m.content)}</div>
            ${tcs ? `<div style="margin-top:8px;display:flex;gap:5px;flex-wrap:wrap;">${tcs}</div>` : ""}
            ${refs ? `<div style="margin-top:6px;font-size:11px;color:var(--muted);">References: ${refs}</div>` : ""}
            ${meta.approval_required ? `<div style="margin-top:8px;"><button class="btn btn-sm btn-warn cop-goto-approvals">Open Human Approval Center</button></div>` : ""}
          </div>
        `;
      }).join("");
      stream.scrollTop = stream.scrollHeight;
      stream.querySelectorAll(".cop-goto-approvals").forEach((b) => {
        b.addEventListener("click", () => navigate("approvals"));
      });
    }

    root.innerHTML = `
      <div class="page-header">
        <div class="page-title-wrap">
          <h1>CYBERSHIELD INTELLIGENCE COPILOT</h1>
          <p>Evidence-backed SOC assistant connected to the orchestrator, authorized Tool Registry, and persisted telemetry.</p>
        </div>
        <div class="page-actions">
          <span class="badge tag-ai">No Hidden Chain-of-Thought · Evidence &amp; Traces Shown</span>
        </div>
      </div>

      <div class="grid-2">
        <div class="card" style="display:flex;flex-direction:column;gap:12px;">
          <div class="card-head" style="margin-bottom:0;">
            <h3 class="card-title">Analyst Copilot Workspace</h3>
            <span class="card-subtitle">Grounded in SQLite + Tool Registry</span>
          </div>

          <div style="display:flex;flex-wrap:wrap;gap:6px;">
            ${SUGGESTED_PROMPTS.map((p) => `<button class="btn btn-sm cop-suggest" data-q="${escapeHtml(p)}">${escapeHtml(p)}</button>`).join("")}
          </div>

          <div class="chat-stream" id="copilot-stream"></div>

          <div style="display:flex;gap:8px;">
            <input class="input" id="copilot-input" placeholder="Ask Copilot to investigate alerts, IPs, CVEs, posture, or agent health..." />
            <button class="btn btn-primary" id="copilot-send">${icon("sparkles", 15)} Ask Copilot</button>
          </div>
        </div>

        <div class="card">
          <div class="card-head">
            <div>
              <h3 class="card-title">AI Tool Registry (${tools.length} Authorized Tools)</h3>
              <div class="card-subtitle">Strict allowlisted interface — zero unrestricted shell execution</div>
            </div>
          </div>
          <div style="max-height:380px;overflow-y:auto;display:grid;gap:8px;margin-bottom:14px;">
            ${tools.map((t) => `
              <div style="padding:10px 12px;border:1px solid var(--border);border-radius:10px;background:rgba(8,13,24,0.6);">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                  <strong style="color:var(--accent);font-family:var(--mono);font-size:12px;">${escapeHtml(t.name)}</strong>
                  <span class="badge tag-neutral">Role >= ${escapeHtml(t.required_permission)}</span>
                </div>
                <div style="font-size:12px;color:var(--muted);margin:4px 0;">${escapeHtml(t.description)}</div>
                <div style="display:flex;justify-content:space-between;align-items:center;font-size:11px;color:var(--muted);">
                  <span>Calls: ${t.stats.calls} · Failures: ${t.stats.failures}</span>
                  <button class="btn btn-sm tool-run-btn" data-tool="${escapeHtml(t.name)}">Test Tool</button>
                </div>
              </div>
            `).join("")}
          </div>
          <div id="tool-output-box" style="font-size:12px;background:#080d18;padding:10px;border-radius:8px;border:1px solid var(--border);max-height:150px;overflow-y:auto;">
            <strong>Tool Execution Log (${executions.length} recent):</strong>
            ${executions.slice(0, 5).map((e) => `<div style="margin-top:4px;color:var(--muted);">[${escapeHtml(formatTime(e.timestamp))}] <code>${escapeHtml(e.tool_name)}</code> · ${escapeHtml(e.status)} (${e.duration_ms}ms)</div>`).join("") || " Ready."}
          </div>
        </div>
      </div>
    `;

    renderChat();

    async function sendQuestion(text) {
      const q = (text ?? root.querySelector("#copilot-input").value).trim();
      if (!q) return;
      const sendBtn = root.querySelector("#copilot-send");
      sendBtn.disabled = true;
      sendBtn.textContent = "Analyzing...";
      try {
        await api("/api/copilot/chat", { method: "POST", body: JSON.stringify({ question: q }) });
        root.querySelector("#copilot-input").value = "";
        const refreshed = await api("/api/copilot/history");
        messages = refreshed.messages || [];
        renderChat();
      } catch (err) {
        toast(err.message, "error");
      } finally {
        sendBtn.disabled = false;
        sendBtn.innerHTML = `${icon("sparkles", 15)} Ask Copilot`;
      }
    }

    root.querySelector("#copilot-send")?.addEventListener("click", () => sendQuestion());
    root.querySelector("#copilot-input")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") sendQuestion();
    });
    root.querySelectorAll(".cop-suggest").forEach((b) => {
      b.addEventListener("click", () => sendQuestion(b.getAttribute("data-q")));
    });
    root.querySelectorAll(".tool-run-btn").forEach((b) => {
      b.addEventListener("click", async () => {
        const name = b.getAttribute("data-tool");
        const defaults = {
          lookup_ip_reputation: { ip: "185.220.101.45" },
          lookup_domain_reputation: { domain_or_url: "micros0ft-sso-verify.com" },
          investigate_file_hash: { hash: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" },
          search_logs: { query: "ssh" },
          lookup_vulnerability: { cve_id: "CVE-2024-6387" },
          lookup_mitre_technique: { technique_id: "T1566.002" },
        };
        try {
          const out = await api(`/api/tools/${name}/execute`, {
            method: "POST",
            body: JSON.stringify({ params: defaults[name] || {} }),
          });
          root.querySelector("#tool-output-box").innerHTML = `<strong>${escapeHtml(name)} (${out.duration_ms}ms):</strong><pre style="margin:6px 0 0;white-space:pre-wrap;">${escapeHtml(JSON.stringify(out.result, null, 2).slice(0, 900))}</pre>`;
          toast(`Executed tool ${name}`);
        } catch (err) {
          toast(err.message, "error");
        }
      });
    });
  } catch (err) {
    root.innerHTML = errorHtml(err);
  }
}

export async function renderThreatIntel(root) {
  root.innerHTML = loadingHtml("Loading Threat Intelligence Center...");
  try {
    const data = await api("/api/threat-intel");
    root.innerHTML = `
      <div class="page-header">
        <div class="page-title-wrap">
          <h1>Threat Intelligence Center</h1>
          <p>Investigate IPs, domains, URLs, and SHA-256 hashes with explicit source and verification status.</p>
        </div>
        <span class="badge tag-sim">${escapeHtml(data.source_notice)}</span>
      </div>

      <div class="card" style="margin-bottom:16px;">
        <div class="card-head"><h3 class="card-title">IOC Enrichment &amp; Reputation Lookup</h3></div>
        <div style="display:flex;gap:10px;flex-wrap:wrap;">
          <input class="input" id="ti-input" style="flex:1;min-width:240px;" placeholder="Enter IP (185.220.101.45), Domain/URL (paypa1-security-alert.net), or SHA-256 hash..." />
          <select class="select" id="ti-type" style="width:auto;">
            <option value="AUTO">Auto-Detect IOC Type</option>
            <option value="IP">IP Address</option>
            <option value="DOMAIN">Domain / URL</option>
            <option value="HASH">SHA-256 Hash</option>
          </select>
          <button class="btn btn-primary" id="ti-search-btn">${icon("globe", 15)} Investigate IOC</button>
        </div>
        <div id="ti-result" style="margin-top:14px;"></div>
      </div>

      <div class="grid-3" style="margin-bottom:16px;">
        <div class="card">
          <div class="card-head"><h3 class="card-title">Known Threat IPs (${data.known_ips.length})</h3></div>
          ${data.known_ips.map((x) => `
            <div style="padding:8px 0;border-bottom:1px solid var(--border);font-size:12px;">
              <div><code>${escapeHtml(x.ip)}</code> ${sevBadge(x.reputation === "MALICIOUS" ? "CRITICAL" : "HIGH")}</div>
              <div style="color:var(--muted);margin-top:2px;">${escapeHtml(x.actor)} · ${escapeHtml(x.geolocation)} · ${escapeHtml(x.asn)}</div>
            </div>
          `).join("")}
        </div>
        <div class="card">
          <div class="card-head"><h3 class="card-title">Malicious Domains (${data.known_domains.length})</h3></div>
          ${data.known_domains.map((x) => `
            <div style="padding:8px 0;border-bottom:1px solid var(--border);font-size:12px;">
              <div><code>${escapeHtml(x.domain)}</code> ${sevBadge(x.reputation === "MALICIOUS" ? "CRITICAL" : "HIGH")}</div>
              <div style="color:var(--muted);margin-top:2px;">${escapeHtml(x.category)} · Confidence ${Math.round(x.confidence * 100)}%</div>
            </div>
          `).join("")}
        </div>
        <div class="card">
          <div class="card-head"><h3 class="card-title">Malware File Hashes (${data.known_hashes.length})</h3></div>
          ${data.known_hashes.map((x) => `
            <div style="padding:8px 0;border-bottom:1px solid var(--border);font-size:12px;">
              <div><code>${escapeHtml(x.hash.slice(0, 20))}...</code> ${sevBadge(x.reputation === "MALICIOUS" ? "CRITICAL" : "LOW")}</div>
              <div style="color:var(--muted);margin-top:2px;">${escapeHtml(x.family)}</div>
            </div>
          `).join("")}
        </div>
      </div>

      <div class="card">
        <div class="card-head"><h3 class="card-title">Observed Incident Enrichments</h3></div>
        ${(data.observed_enrichments || []).length ? `
          <div class="table-wrap">
            <table>
              <thead><tr><th>Type</th><th>Indicator</th><th>Reputation</th><th>Attribution</th><th>Geo / ASN</th><th>Incident</th></tr></thead>
              <tbody>
                ${data.observed_enrichments.map((e) => `
                  <tr>
                    <td>${escapeHtml(e.ioc_type)}</td>
                    <td><code>${escapeHtml(e.value.slice(0, 36))}</code></td>
                    <td>${sevBadge(e.reputation === "MALICIOUS" ? "CRITICAL" : "HIGH")}</td>
                    <td>${escapeHtml(e.attribution)}</td>
                    <td style="font-size:12px;color:var(--muted);">${escapeHtml([e.geolocation, e.asn].filter(Boolean).join(" · ") || "—")}</td>
                    <td><code>${escapeHtml(e.incident_id)}</code></td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        ` : emptyHtml("No IOC enrichments observed in incidents yet")}
      </div>
    `;

    root.querySelector("#ti-search-btn")?.addEventListener("click", async () => {
      const indicator = root.querySelector("#ti-input").value.trim();
      const type = root.querySelector("#ti-type").value;
      if (!indicator) return toast("Enter an indicator to investigate", "error");
      try {
        const res = await api("/api/threat-intel/lookup", {
          method: "POST",
          body: JSON.stringify({ indicator, type }),
        });
        root.querySelector("#ti-result").innerHTML = `
          <div style="padding:14px;border-radius:10px;background:#080d18;border:1px solid var(--border-strong);">
            <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
              <strong>${escapeHtml(res.ioc_type)}: <code>${escapeHtml(res.value)}</code></strong>
              <span class="badge ${res.matched ? "sev-CRITICAL" : "tag-neutral"}">${escapeHtml(res.reputation)}</span>
            </div>
            <div style="font-size:12px;color:var(--muted);">
              Source: <strong>${escapeHtml(res.source)}</strong> · Verified Match: <strong>${res.verified ? "Yes (Local KB)" : "No"}</strong> · Historical Telemetry Sightings: <strong>${res.historical_observations ?? 0}</strong>
            </div>
            ${res.lookalike_target ? `<div style="margin-top:6px;color:var(--warning);font-size:12px;">Brand Lookalike Detected: impersonates <strong>${escapeHtml(res.lookalike_target)}</strong></div>` : ""}
            ${Object.keys(res.details || {}).length ? `<pre style="margin:8px 0 0;font-size:12px;white-space:pre-wrap;">${escapeHtml(JSON.stringify(res.details, null, 2))}</pre>` : ""}
          </div>
        `;
      } catch (err) {
        toast(err.message, "error");
      }
    });
  } catch (err) {
    root.innerHTML = errorHtml(err);
  }
}

export async function renderNetworkIntel(root) {
  root.innerHTML = loadingHtml("Building Network Intelligence & Digital Twin...");
  try {
    const topo = await api("/api/network/topology");
    const nodes = topo.nodes || [];
    const edges = topo.edges || [];
    const assets = nodes.filter((n) => n.type === "ASSET");
    const peers = nodes.filter((n) => n.type !== "ASSET");

    const pos = {};
    peers.forEach((n, i) => { pos[n.id] = { x: 110, y: 55 + i * 74, node: n }; });
    assets.forEach((n, i) => {
      const col = i % 2;
      const row = Math.floor(i / 2);
      pos[n.id] = { x: 370 + col * 240, y: 60 + row * 105, node: n };
    });
    const svgH = Math.max(340, Math.max(peers.length * 74, Math.ceil(assets.length / 2) * 105) + 60);

    const edgeSvg = edges.map((e) => {
      const a = pos[e.source];
      const b = pos[e.target];
      if (!a || !b) return "";
      const col = e.suspicious ? "#ff4d5e" : "#31d6a3";
      return `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${col}" stroke-width="${e.suspicious ? 2.4 : 1.5}" stroke-opacity="0.7"/>`;
    }).join("");

    const nodeSvg = Object.values(pos).map(({ x, y, node }) => {
      const col = node.risk_score >= 75 ? "#ff4d5e" : node.risk_score >= 45 ? "#ffb547" : "#00d5ff";
      return `
        <g class="net-node" data-id="${escapeHtml(node.id)}" style="cursor:pointer;">
          <rect x="${x - 80}" y="${y - 24}" width="160" height="48" rx="10" fill="#111c2e" stroke="${col}" stroke-width="1.6"/>
          <text x="${x}" y="${y - 4}" text-anchor="middle" fill="#F4F7FC" font-size="11" font-weight="700">${escapeHtml(node.label)}</text>
          <text x="${x}" y="${y + 13}" text-anchor="middle" fill="#94A3B8" font-size="10">${escapeHtml(node.criticality)} · Risk ${node.risk_score}</text>
        </g>`;
    }).join("");

    root.innerHTML = `
      <div class="page-header">
        <div class="page-title-wrap">
          <h1>Network Intelligence &amp; Digital Twin</h1>
          <p>Monitored asset graph, observed traffic connections, and isolated blast-radius simulation.</p>
        </div>
        <span class="badge tag-sim">${escapeHtml(topo.data_notice)}</span>
      </div>

      <div class="grid-2" style="margin-bottom:16px;">
        <div class="card">
          <div class="card-head">
            <h3 class="card-title">Interactive Asset &amp; Traffic Topology</h3>
            <span class="card-subtitle">Red edges = suspicious traffic</span>
          </div>
          <svg viewBox="0 0 740 ${svgH}" width="100%" style="background:#080d18;border-radius:10px;border:1px solid var(--border);">
            ${edgeSvg}
            ${nodeSvg}
          </svg>
          <div id="net-node-detail" style="margin-top:10px;font-size:12px;color:var(--muted);">Click any node in the graph to inspect exposed services and role.</div>
        </div>

        <div class="card">
          <div class="card-head">
            <div>
              <h3 class="card-title">Cybersecurity Digital Twin (Impact Lab)</h3>
              <div class="card-subtitle">Safe what-if simulation without modifying real hosts</div>
            </div>
            <span class="badge tag-sim">ISOLATED TWIN</span>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
            <select class="select" id="twin-asset" style="flex:1;">
              ${assets.map((a) => `<option value="${escapeHtml(a.id)}">${escapeHtml(a.id)} (${escapeHtml(a.role)})</option>`).join("")}
            </select>
            <button class="btn btn-primary" id="twin-run-btn">${icon("play", 14)} Simulate Blast Radius</button>
          </div>
          <div id="twin-output">${emptyHtml("Select an asset and simulate incident impact", "Evaluates trust relationships, criticality weights, and posture exposures.")}</div>
        </div>
      </div>

      <div class="card">
        <div class="card-head"><h3 class="card-title">Observed Network Connections (${edges.length})</h3></div>
        ${edges.length ? `
          <div class="table-wrap">
            <table>
              <thead><tr><th>Source</th><th>Target Host</th><th>Events</th><th>Severity</th><th>Actions Observed</th></tr></thead>
              <tbody>
                ${edges.map((e) => `
                  <tr>
                    <td><code>${escapeHtml(e.source)}</code></td>
                    <td><code>${escapeHtml(e.target)}</code></td>
                    <td>${e.count}</td>
                    <td>${sevBadge(e.severity)}</td>
                    <td>${escapeHtml((e.actions || []).join(", "))}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        ` : emptyHtml("No network telemetry recorded yet")}
      </div>
    `;

    root.querySelectorAll(".net-node").forEach((g) => {
      g.addEventListener("click", () => {
        const node = nodes.find((n) => n.id === g.getAttribute("data-id"));
        if (!node) return;
        root.querySelector("#net-node-detail").innerHTML = `
          <strong>${escapeHtml(node.label)}</strong> (${escapeHtml(node.role)} · ${escapeHtml(node.os)}) —
          Criticality: <strong>${escapeHtml(node.criticality)}</strong> · Exposed: <code>${escapeHtml((node.exposed_services || []).join(", ") || "None")}</code>
        `;
      });
    });

    root.querySelector("#twin-run-btn")?.addEventListener("click", async () => {
      const asset_id = root.querySelector("#twin-asset").value;
      try {
        const res = await api("/api/network/simulate-impact", {
          method: "POST",
          body: JSON.stringify({ asset_id }),
        });
        root.querySelector("#twin-output").innerHTML = `
          <div style="padding:12px;border-radius:10px;background:#080d18;border:1px solid var(--border-strong);">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
              <strong>Simulated Impact Score: ${res.estimated_impact_score}/100</strong>
              <span class="badge tag-sim">SIMULATED ONLY</span>
            </div>
            <div style="font-size:12px;color:var(--muted);margin-bottom:8px;">${escapeHtml(res.warning)}</div>
            <div style="font-size:12px;"><strong>Reachable Assets (Blast Radius):</strong></div>
            <ul style="margin:4px 0 8px;padding-left:18px;font-size:12px;">
              ${(res.blast_radius_assets || []).map((b) => `<li><code>${escapeHtml(b.asset)}</code> (${escapeHtml(b.criticality)}) — ${escapeHtml(b.exposure_reason)}</li>`).join("")}
            </ul>
            <div style="font-size:12px;"><strong>Preventive Controls:</strong></div>
            <ul style="margin:4px 0 0;padding-left:18px;font-size:12px;color:var(--muted);">
              ${(res.recommended_controls || []).map((c) => `<li>${escapeHtml(c)}</li>`).join("")}
            </ul>
          </div>
        `;
      } catch (err) { toast(err.message, "error"); }
    });
  } catch (err) {
    root.innerHTML = errorHtml(err);
  }
}

export async function renderVulnerabilities(root) {
  root.innerHTML = loadingHtml("Loading Vulnerability & Posture Management...");
  try {
    const data = await api("/api/vulnerabilities");
    const cves = data.cves || [];
    const posture = data.posture_findings || [];

    async function updateStatus(findingKey, cveOrFinding, asset, status) {
      const note = status === "VERIFIED_REMEDIATED"
        ? prompt("Enter verification evidence (e.g. patch version & scan check) before marking VERIFIED_REMEDIATED:")
        : "Updated via Vulnerability Management Console";
      if (note === null) return;
      try {
        await api("/api/vulnerabilities/status", {
          method: "POST",
          body: JSON.stringify({ finding_key: findingKey, cve_or_finding: cveOrFinding, asset, status, note }),
        });
        toast(`Updated ${cveOrFinding} -> ${status}`);
        renderVulnerabilities(root);
      } catch (err) { toast(err.message, "error"); }
    }

    root.innerHTML = `
      <div class="page-header">
        <div class="page-title-wrap">
          <h1>Vulnerability Management</h1>
          <p>Authoritative CVE prioritization, missing patches, weak configurations, and verified remediation tracking.</p>
        </div>
        <span class="badge tag-neutral">Verification Required Before Closing</span>
      </div>

      <div class="notice-banner">${escapeHtml(data.reference_notice)}</div>

      <div class="card" style="margin-bottom:16px;">
        <div class="card-head"><h3 class="card-title">CVE Catalog &amp; Active Exploitation Tracking (${cves.length})</h3></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>CVE</th><th>CVSS</th><th>Title</th><th>Linked Incidents</th><th>Remediation Guidance</th><th>Tracking Status</th></tr></thead>
            <tbody>
              ${cves.map((v) => `
                <tr>
                  <td><strong><code>${escapeHtml(v.cve_id)}</code></strong>${v.actively_exploited ? `<div style="margin-top:3px;"><span class="badge sev-CRITICAL">ACTIVELY EXPLOITED</span></div>` : ""}</td>
                  <td>${sevBadge(v.severity)} <strong>${v.cvss}</strong></td>
                  <td>${escapeHtml(v.title)}</td>
                  <td>${(v.linked_incidents || []).map((id) => `<code>${escapeHtml(id)}</code>`).join(" ") || "—"}</td>
                  <td style="font-size:12px;color:var(--muted);">${escapeHtml(v.remediation)}</td>
                  <td>
                    <select class="select vuln-status-sel" data-key="${escapeHtml(v.finding_key)}" data-cve="${escapeHtml(v.cve_id)}" data-asset="Catalog" style="min-width:165px;">
                      ${["OPEN", "IN_PROGRESS", "PATCH_PENDING_VERIFY", "VERIFIED_REMEDIATED"].map((st) => `<option value="${st}" ${v.status === st ? "selected" : ""}>${st}</option>`).join("")}
                    </select>
                  </td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-head"><h3 class="card-title">Asset Posture: Missing Patches, Weak Configs &amp; Exposed Services (${posture.length})</h3></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Asset</th><th>Criticality</th><th>Type</th><th>Finding</th><th>Remediation</th><th>Status</th></tr></thead>
            <tbody>
              ${posture.map((p) => `
                <tr>
                  <td><code>${escapeHtml(p.asset)}</code></td>
                  <td>${sevBadge(p.criticality)}</td>
                  <td><span class="badge tag-neutral">${escapeHtml(p.finding_type)}</span></td>
                  <td>${escapeHtml(p.detail)}</td>
                  <td style="font-size:12px;color:var(--muted);">${escapeHtml(p.remediation)}</td>
                  <td>
                    <select class="select vuln-status-sel" data-key="${escapeHtml(p.finding_key)}" data-cve="${escapeHtml(p.finding_type)}" data-asset="${escapeHtml(p.asset)}" style="min-width:165px;">
                      ${["OPEN", "IN_PROGRESS", "PATCH_PENDING_VERIFY", "VERIFIED_REMEDIATED"].map((st) => `<option value="${st}" ${p.status === st ? "selected" : ""}>${st}</option>`).join("")}
                    </select>
                  </td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;

    root.querySelectorAll(".vuln-status-sel").forEach((sel) => {
      sel.addEventListener("change", () => {
        updateStatus(
          sel.getAttribute("data-key"),
          sel.getAttribute("data-cve"),
          sel.getAttribute("data-asset"),
          sel.value
        );
      });
    });
  } catch (err) {
    root.innerHTML = errorHtml(err);
  }
}

export async function renderPhishingAnalysis(root, navigate) {
  root.innerHTML = loadingHtml("Loading Phishing Analysis Workbench...");
  try {
    const incRes = await api("/api/incidents");
    const phishIncs = (incRes.incidents || []).filter((i) => i.category.toLowerCase().includes("phishing"));

    root.innerHTML = `
      <div class="page-header">
        <div class="page-title-wrap">
          <h1>Phishing &amp; Social Engineering Analysis</h1>
          <p>Evaluate SPF/DKIM/DMARC, lookalike domains, URLs, attachments, and urgency lures safely.</p>
        </div>
        <span class="badge sev-HIGH">Untrusted Content Isolated (Never Auto-Opened)</span>
      </div>

      <div class="grid-2" style="margin-bottom:16px;">
        <div class="card">
          <div class="card-head"><h3 class="card-title">Submit Suspicious Email / Artifact</h3></div>
          <div class="grid-2" style="gap:10px;margin-bottom:10px;">
            <div><label class="field-label">Sender Address</label><input class="input" id="ph-sender" value="security-notice@paypa1-security-alert.net" /></div>
            <div><label class="field-label">Reply-To Address</label><input class="input" id="ph-reply" value="drop@external-mailer.xyz" /></div>
            <div><label class="field-label">Recipient</label><input class="input" id="ph-recipient" value="finance.lead@org.local" /></div>
            <div><label class="field-label">Subject</label><input class="input" id="ph-subject" value="URGENT: Account Suspended - Verify Password Immediately" /></div>
            <div><label class="field-label">SPF Result</label><select class="select" id="ph-spf"><option>fail</option><option>softfail</option><option>pass</option></select></div>
            <div><label class="field-label">DKIM Result</label><select class="select" id="ph-dkim"><option>fail</option><option>pass</option></select></div>
            <div><label class="field-label">DMARC Result</label><select class="select" id="ph-dmarc"><option>fail</option><option>pass</option></select></div>
            <div><label class="field-label">Attachments (comma-sep)</label><input class="input" id="ph-att" value="SSO_Reset_Instructions.html" /></div>
          </div>
          <div style="margin-bottom:10px;">
            <label class="field-label">Email Body &amp; URLs (treated strictly as untrusted text)</label>
            <textarea class="textarea" id="ph-body">Your corporate account will be locked within 2 hours. Verify your password and MFA token immediately at https://paypa1-security-alert.net/verify</textarea>
          </div>
          <button class="btn btn-primary" id="ph-submit-btn">${icon("mail", 15)} Analyze via PhishingAnalysisAgent</button>
        </div>

        <div class="card">
          <div class="card-head"><h3 class="card-title">Analysis Result &amp; Defensive Recommendations</h3></div>
          <div id="ph-result">${emptyHtml("Submit an email artifact to inspect risk classification, evidence, and HITL actions")}</div>
        </div>
      </div>

      <div class="card">
        <div class="card-head"><h3 class="card-title">Recent Phishing Incidents (${phishIncs.length})</h3></div>
        ${phishIncs.length ? phishIncs.map((inc) => `
          <div class="queue-item ph-inc-row" data-id="${escapeHtml(inc.incident_id)}">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <strong>${escapeHtml(inc.title)}</strong>
              <div>${sevBadge(inc.severity)} <span class="badge tag-neutral">${inc.risk_score}/100</span></div>
            </div>
            <div style="font-size:12px;color:var(--muted);margin-top:4px;">${escapeHtml(inc.executive_summary)}</div>
          </div>
        `).join("") : emptyHtml("No phishing incidents recorded yet")}
      </div>
    `;

    root.querySelectorAll(".ph-inc-row").forEach((el) => {
      el.addEventListener("click", () => navigate("incidents", { id: el.getAttribute("data-id") }));
    });

    root.querySelector("#ph-submit-btn")?.addEventListener("click", async () => {
      const btn = root.querySelector("#ph-submit-btn");
      btn.disabled = true;
      try {
        const atts = root.querySelector("#ph-att").value.split(",").map((s) => s.trim()).filter(Boolean);
        const inc = await api("/api/analyze/phishing", {
          method: "POST",
          body: JSON.stringify({
            sender: root.querySelector("#ph-sender").value,
            reply_to: root.querySelector("#ph-reply").value,
            recipient: root.querySelector("#ph-recipient").value,
            subject: root.querySelector("#ph-subject").value,
            spf_result: root.querySelector("#ph-spf").value,
            dkim_result: root.querySelector("#ph-dkim").value,
            dmarc_result: root.querySelector("#ph-dmarc").value,
            attachments: atts,
            body: root.querySelector("#ph-body").value,
            reported_by_user: true,
          }),
        });
        const phTrace = (inc.agent_traces || []).find((t) => t.agent_name === "PhishingAnalysisAgent") || {};
        root.querySelector("#ph-result").innerHTML = `
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
            <strong><code>${escapeHtml(inc.incident_id)}</code></strong>
            <div>${sevBadge(inc.severity)} <span class="badge tag-ai">Confidence ${Math.round((phTrace.confidence || 0) * 100)}%</span></div>
          </div>
          <p style="font-size:13px;">${escapeHtml(inc.executive_summary)}</p>
          <div style="font-size:12px;margin-bottom:10px;">
            <strong>Evidence Signals:</strong>
            <ul style="margin:4px 0;padding-left:18px;color:var(--muted);">
              ${(phTrace.signals_detected || []).map((s) => `<li>${escapeHtml(s)}</li>`).join("") || "<li>No malicious indicators</li>"}
            </ul>
          </div>
          <div style="font-size:12px;margin-bottom:12px;">
            <strong>Recommended Actions (${(inc.recommended_actions || []).length}):</strong>
            ${(inc.recommended_actions || []).map((a) => `<div><code>${escapeHtml(a.action_type)}</code> &rarr; ${escapeHtml(a.target)} (${escapeHtml(a.status)})</div>`).join("")}
          </div>
          <button class="btn btn-sm btn-primary" id="ph-open-inc">Open Full Incident Workspace</button>
        `;
        root.querySelector("#ph-open-inc")?.addEventListener("click", () => navigate("incidents", { id: inc.incident_id }));
        toast(`Phishing analyzed: ${inc.severity} (${inc.risk_score}/100)`);
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });
  } catch (err) {
    root.innerHTML = errorHtml(err);
  }
}
