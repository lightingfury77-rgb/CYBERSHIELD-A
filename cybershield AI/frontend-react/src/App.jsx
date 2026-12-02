import React, { useEffect, useState } from "react";

const API_BASE = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

async function requestJson(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      "X-CyberShield-Role": "ANALYST",
      "X-CyberShield-Actor": "SOC-Analyst",
      ...(options.headers || {}),
    },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || data.detail || `Request failed (${res.status})`);
  }
  return data;
}

export default function App() {
  const [overview, setOverview] = useState(null);
  const [incidents, setIncidents] = useState([]);
  const [scenarios, setScenarios] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [health, setHealth] = useState(null);
  const [copilotPrompt, setCopilotPrompt] = useState("");
  const [copilotAnswer, setCopilotAnswer] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function loadAll() {
    try {
      setError("");
      const [h, s, i, ov] = await Promise.all([
        requestJson("/api/health"),
        requestJson("/api/scenarios"),
        requestJson("/api/incidents"),
        requestJson("/api/soc/overview"),
      ]);
      setHealth(h);
      setScenarios(s.scenarios || []);
      setIncidents(i.incidents || []);
      setOverview(ov);
      if (!selectedId && i.incidents?.length) {
        setSelectedId(i.incidents[0].incident_id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to connect to CYBERSHIELD AI API");
    }
  }

  useEffect(() => {
    loadAll();
  }, []);

  async function simulate(scenario_id) {
    try {
      setBusy(true);
      setError("");
      const inc = await requestJson("/api/simulate", {
        method: "POST",
        body: JSON.stringify({ scenario_id }),
      });
      setSelectedId(inc.incident_id);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Simulation failed");
    } finally {
      setBusy(false);
    }
  }

  async function decide(incidentId, actionId, decision) {
    try {
      setBusy(true);
      setError("");
      await requestJson(`/api/incidents/${incidentId}/actions/${actionId}/decision`, {
        method: "POST",
        body: JSON.stringify({ decision, actor: "SOC-Analyst" }),
      });
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to record decision");
    } finally {
      setBusy(false);
    }
  }

  async function askCopilot() {
    if (!copilotPrompt.trim()) return;
    try {
      setBusy(true);
      const reply = await requestJson("/api/copilot/chat", {
        method: "POST",
        body: JSON.stringify({ question: copilotPrompt }),
      });
      setCopilotAnswer(reply);
      setCopilotPrompt("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Copilot query failed");
    } finally {
      setBusy(false);
    }
  }

  const selected = incidents.find((x) => x.incident_id === selectedId);
  const kpis = overview?.kpis || {};

  return (
    <div style={{ fontFamily: "Inter, system-ui, sans-serif", padding: 24, background: "#080D18", color: "#F4F7FC", minHeight: "100vh" }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 16, flexWrap: "wrap", marginBottom: 20 }}>
        <div>
          <h1 style={{ margin: 0 }}>CYBERSHIELD AI</h1>
          <small style={{ color: "#94A3B8" }}>
            Orchestrator: {health?.orchestrator_engine || "..."} | AI Mode: {health?.gemini_mode || "..."} | Events: {kpis.total_security_events ?? 0} | Pending HITL: {kpis.pending_approvals ?? 0}
          </small>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {scenarios.map((s) => (
            <button key={s.scenario_id} disabled={busy} onClick={() => simulate(s.scenario_id)}>
              {s.name}
            </button>
          ))}
        </div>
      </header>

      {error && (
        <div style={{ padding: 12, marginBottom: 16, borderRadius: 8, background: "rgba(255,77,94,0.16)", border: "1px solid #FF4D5E", color: "#fecdd3" }}>
          {error}
        </div>
      )}

      <div style={{ display: "grid", gridTemplateColumns: "340px 1fr", gap: 16 }}>
        <aside>
          {incidents.map((inc) => (
            <div
              key={inc.incident_id}
              onClick={() => setSelectedId(inc.incident_id)}
              style={{
                padding: 12,
                marginBottom: 8,
                borderRadius: 10,
                cursor: "pointer",
                background: inc.incident_id === selectedId ? "#16243b" : "#111C2E",
                border: "1px solid rgba(148,163,184,0.16)",
              }}
            >
              <strong>[{inc.severity} · {inc.risk_score}]</strong> {inc.title}
              <div style={{ fontSize: 12, color: "#94A3B8" }}>{inc.status}</div>
            </div>
          ))}
        </aside>

        <section style={{ background: "#111C2E", padding: 20, borderRadius: 14, border: "1px solid rgba(148,163,184,0.16)" }}>
          {selected ? (
            <>
              <h2>{selected.title}</h2>
              <p>{selected.executive_summary}</p>
              <h3>Recommended Defensive Actions (Human Approval Gate)</h3>
              {(selected.recommended_actions || []).map((act) => (
                <div key={act.action_id} style={{ padding: 10, marginBottom: 8, background: "#0C1322", borderRadius: 8 }}>
                  <strong>{act.action_type}</strong> &rarr; <code>{act.target}</code> ({act.status})
                  <p style={{ margin: "4px 0", fontSize: 13, color: "#94A3B8" }}>{act.description}</p>
                  {(act.status === "PENDING" || act.status === "REVIEW_REQUESTED") && (
                    <div style={{ display: "flex", gap: 8 }}>
                      <button disabled={busy} onClick={() => decide(selected.incident_id, act.action_id, "APPROVED")}>Approve</button>
                      <button disabled={busy} onClick={() => decide(selected.incident_id, act.action_id, "REJECTED")}>Reject</button>
                      <button disabled={busy} onClick={() => decide(selected.incident_id, act.action_id, "REVIEW_REQUESTED")}>Review</button>
                    </div>
                  )}
                </div>
              ))}
            </>
          ) : (
            <p>No incident selected.</p>
          )}

          <div style={{ marginTop: 20, paddingTop: 16, borderTop: "1px solid rgba(148,163,184,0.16)" }}>
            <h3>CYBERSHIELD INTELLIGENCE COPILOT</h3>
            <div style={{ display: "flex", gap: 8 }}>
              <input
                value={copilotPrompt}
                onChange={(e) => setCopilotPrompt(e.target.value)}
                placeholder="Ask Copilot about incidents, IPs, or agent health..."
                style={{ flex: 1, padding: 8, background: "#080D18", color: "#F4F7FC", border: "1px solid rgba(148,163,184,0.2)", borderRadius: 8 }}
              />
              <button disabled={busy} onClick={askCopilot}>Ask</button>
            </div>
            {copilotAnswer && (
              <pre style={{ marginTop: 10, padding: 10, background: "#080D18", borderRadius: 8, whiteSpace: "pre-wrap", fontSize: 12 }}>
                {copilotAnswer.content}
              </pre>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
