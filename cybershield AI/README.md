# CYBERSHIELD AI — Agentic Cyber Threat Detection & Response Platform

**Detect. Investigate. Collaborate. Decide. Defend.**

An **Agentic AI-powered cybersecurity operations platform** that monitors multi-source security telemetry, dispatches 5 specialized AI agents through a LangGraph-compatible stateful orchestration pipeline, maintains structured agent memory and tool governance, and enforces **Human-in-the-Loop (HITL)** approval gates before containment actions.

## Specialized AI Agents
1. **LogMonitorAgent** (`cybershield/agents/log_monitor.py`): Monitors `auth`, `edr`, `firewall`, `dns`, `cloud_iam`, and `email` telemetry for attack patterns, velocity spikes, and exfiltration volumes.
2. **PhishingAnalysisAgent** (`cybershield/agents/phishing_agent.py`): Evaluates SPF/DKIM/DMARC authentication, Sender/Reply-To mismatches, lookalike domains, URLs, risky attachments, and urgency cues.
3. **ThreatIntelAgent** (`cybershield/agents/threat_intel.py`): Enriches IPs (GeoIP & ASN), domains, and SHA-256 hashes against the built-in Threat Knowledge Base and maps behaviors to **MITRE ATT&CK**.
4. **VulnerabilityRiskAgent** (`cybershield/agents/vuln_risk.py`): Evaluates CVEs (CVSS), missing patches, weak configurations, exposed services, and asset criticality weights into a documented `0–100` risk score.
5. **IncidentResponseAgent** (`cybershield/agents/incident_response.py`): Generates attack timelines, explainable executive narratives (Gemini API or offline `hybrid-local` fallback), and HITL-gated containment actions.

## Key Platform Modules (`web/`)
- **Overview & Executive SOC Dashboard**: Live KPIs, date & severity filters, and 8 interactive SVG charts with hover tooltips.
- **Live Threat Monitor**: Multi-source event stream (explicitly labeled simulated mode), event inspection modal, analyst notes, assignment, review, and escalation.
- **AI Agent Command Center**: Interactive 11-step workflow graph, live status across all 5 agents, execution history, and Agent Communication Timeline.
- **CYBERSHIELD INTELLIGENCE COPILOT & Tool Registry**: Evidence-backed SOC assistant backed by 13 allowlisted tools (`cybershield/tool_registry.py`) and persisted DB state.
- **Investigation Workspace & Agent Memory**: Autonomous investigations with parallel ingestion, checkpoints, retries, cancellation, conflict flags, and `WORKING` / `EPISODIC` / `KNOWLEDGE` memory tiers.
- **Incident Management & Human Approval Center**: 7-tab incident workspace + dedicated HITL queue (`APPROVED` / `REJECTED` / `REVIEW_REQUESTED`) with simulated execution safeguards.
- **Threat Intelligence, Network Digital Twin, Vulnerability Management, Phishing Analysis, MITRE ATT&CK Explorer, Analytics & Observability, Reports (8 types + Markdown/Print PDF), Audit Logs, and RBAC Settings**.

## Quick Start (Zero External Dependencies Required)
Runs immediately on Python 3.11+:

```bash
cd "cybershield AI"
python3 run.py
```

Open **http://127.0.0.1:8000** in your browser.
*(Important: Always access via `http://127.0.0.1:8000`, not by opening `web/index.html` directly as a `file://` URL.)*

### Optional: Enable Gemini API
```bash
export GEMINI_API_KEY="your-api-key"
python3 run.py
```

### Optional: FastAPI / Production Stack
```bash
pip install -r requirements.txt
uvicorn cybershield.api_fastapi:app --reload --port 8000
```

## Running Tests
```bash
python3 -m unittest discover -s tests -v
```
