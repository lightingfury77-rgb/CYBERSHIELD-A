"""CYBERSHIELD INTELLIGENCE COPILOT — Backend-grounded SOC AI Assistant."""

from __future__ import annotations

import re
from typing import Any

from .llm_client import GeminiReasoningClient
from .orchestrator import CyberShieldOrchestrator
from .storage import IncidentRepository
from .tool_registry import ToolRegistry


class CyberShieldCopilot:
    """Routes analyst questions to real tools, orchestrator insights, and persisted DB state."""

    def __init__(
        self,
        *,
        repo: IncidentRepository,
        tools: ToolRegistry,
        orchestrator: CyberShieldOrchestrator,
        llm: GeminiReasoningClient,
    ) -> None:
        self.repo = repo
        self.tools = tools
        self.orchestrator = orchestrator
        self.llm = llm

    def ask(self, question: str, *, actor: str = "SOC-Analyst", actor_role: str = "ANALYST") -> dict[str, Any]:
        clean_q = self.llm.sanitize_untrusted_text(question, max_len=600)
        if not clean_q:
            raise ValueError("Copilot prompt cannot be empty.")

        self.repo.add_copilot_message("user", clean_q, {"actor": actor, "role": actor_role})
        q_low = clean_q.lower()

        tool_calls: list[dict[str, Any]] = []
        references: list[str] = []
        limitations: list[str] = []
        approval_required = False
        evidence_lines: list[str] = []
        workflow_used = "Direct Backend Telemetry Retrieval"

        # 1. Specific IP investigation
        ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", clean_q)
        if ip_match:
            ip = ip_match.group(0)
            workflow_used = "IOC & Telemetry Correlation Workflow"
            res = self.tools.execute("lookup_ip_reputation", {"ip": ip}, actor="Copilot", actor_role=actor_role)
            tool_calls.append({"tool": "lookup_ip_reputation", "duration_ms": res["duration_ms"], "status": res["status"]})
            intel = res["result"]
            evidence_lines.append(
                f"IP `{ip}` reputation: **{intel['reputation']}** (Source: {intel['source']}). "
                f"Historical sightings in local events: {intel['historical_observations']}."
            )
            if intel["details"]:
                d = intel["details"]
                evidence_lines.append(f"Attribution: {d.get('actor')} | Geo: {d.get('geolocation')} | ASN: {d.get('asn')}.")
            references.extend(intel.get("related_event_ids", []))
            if not intel["matched"]:
                limitations.append(f"IP {ip} was not present in the local Threat KB; external live feeds are not connected.")

        # 2. Specific CVE lookup
        cve_match = re.search(r"CVE-\d{4}-\d{4,7}", clean_q, re.I)
        if cve_match:
            cve = cve_match.group(0).upper()
            res = self.tools.execute("lookup_vulnerability", {"cve_id": cve}, actor="Copilot", actor_role=actor_role)
            tool_calls.append({"tool": "lookup_vulnerability", "duration_ms": res["duration_ms"], "status": res["status"]})
            vdata = res["result"].get("data")
            if vdata:
                evidence_lines.append(f"{cve} (CVSS {vdata['cvss']}): {vdata['title']}. Recommended fix: {vdata['remediation']}")
            else:
                limitations.append(f"{cve} is not in the local CVE catalog.")

        # 3. Agent Health
        if any(k in q_low for k in ("health", "agent", "status of all")):
            workflow_used = "Agent Observability & Health Check"
            agents = self.orchestrator.get_agent_runtime_snapshot()
            traces = self.repo.list_execution_traces(limit=100)
            evidence_lines.append(f"Orchestrator Engine: `{self.orchestrator.engine_mode}` across {len(agents)} specialized agents.")
            for a in agents:
                evidence_lines.append(
                    f"- **{a['name']}**: status={a['status']}, completed={a['tasks_completed']}, failures={a['failures']}, last_duration={a['last_duration_ms']}ms"
                )
            evidence_lines.append(f"Persisted execution traces available: {len(traces)}.")

        # 4. Unresolved investigations
        elif "unresolved" in q_low or "open investigation" in q_low:
            workflow_used = "Autonomous Investigation Audit"
            invs = self.repo.list_investigations(limit=50)
            unresolved = [i for i in invs if i.get("status") in {"RUNNING", "QUEUED", "AWAITING_APPROVAL"} or i.get("unresolved_questions")]
            evidence_lines.append(f"Found {len(unresolved)} unresolved or review-pending investigation(s) out of {len(invs)} total.")
            for inv in unresolved[:5]:
                references.append(inv["investigation_id"])
                qs = "; ".join(inv.get("unresolved_questions", [])[:2]) or "Pending HITL approval"
                evidence_lines.append(f"- `{inv['investigation_id']}` ({inv['status']}): {inv['objective']} — Open items: {qs}")

        # 5. Defensive response / containment request (requires HITL approval)
        elif any(k in q_low for k in ("defensive response", "remediate", "block", "quarantine", "contain")):
            workflow_used = "HITL Containment Governance Review"
            incs = self.repo.list_incidents()
            pending = [
                (inc["incident_id"], act)
                for inc in incs
                for act in inc.get("recommended_actions", [])
                if act.get("status") in {"PENDING", "REVIEW_REQUESTED"}
            ]
            approval_required = True
            evidence_lines.append(
                f"CYBERSHIELD policy enforces Human-in-the-Loop approval for disruptive containment. "
                f"There are currently **{len(pending)}** pending containment action(s) awaiting analyst approval."
            )
            for inc_id, act in pending[:5]:
                references.append(inc_id)
                evidence_lines.append(f"- `{inc_id}` -> **{act['action_type']}** on `{act['target']}` ({act['risk_impact']} impact): {act['description']}")

        # 6. Executive Report or Security Posture or Critical Alerts / Active Incidents
        if not evidence_lines:
            workflow_used = "SOC Incident & Posture Correlation"
            res_inc = self.tools.execute("lookup_incident", {}, actor="Copilot", actor_role=actor_role)
            res_ev = self.tools.execute("get_security_events", {"limit": 30}, actor="Copilot", actor_role=actor_role)
            tool_calls.append({"tool": "lookup_incident", "duration_ms": res_inc["duration_ms"], "status": res_inc["status"]})
            tool_calls.append({"tool": "get_security_events", "duration_ms": res_ev["duration_ms"], "status": res_ev["status"]})

            incidents = res_inc["result"].get("incidents", [])
            events = res_ev["result"].get("events", [])
            metrics = self.repo.get_metrics()
            critical_incs = [i for i in incidents if i.get("severity") == "CRITICAL"]
            high_incs = [i for i in incidents if i.get("severity") == "HIGH"]

            evidence_lines.append(
                f"Active SOC Metrics: **{metrics['total_incidents']}** incident(s), "
                f"**{len(critical_incs)}** CRITICAL, **{len(high_incs)}** HIGH, "
                f"average risk score **{metrics['avg_risk_score']}/100**, "
                f"**{metrics['pending_approvals']}** HITL approval(s) pending, **{len(events)}** recent events."
            )
            for inc in incidents[:4]:
                references.append(inc["incident_id"])
                sim_tag = " [SIMULATED]" if inc.get("is_simulated") else ""
                evidence_lines.append(
                    f"- `{inc['incident_id']}` [{inc['severity']} · {inc['risk_score']}/100]{sim_tag} {inc['title']} — Status: {inc['status']}"
                )
            if "high risk" in q_low or "why" in q_low:
                if incidents:
                    top = incidents[0]
                    evidence_lines.append(
                        f"Risk Scoring Basis for `{top['incident_id']}`: "
                        + "; ".join(top.get("explainability_notes", []))
                    )

        if not limitations:
            limitations.append(
                "Local prototype uses SQLite telemetry and built-in Threat/CVE Knowledge Base unless external feeds or Gemini API key are configured."
            )

        evidence_block = "\n".join(evidence_lines)
        llm_reply, llm_mode = self.llm.synthesize_copilot_response(
            question=clean_q,
            evidence_context=evidence_block,
        )
        answer_text = llm_reply or (
            f"**Workflow:** {workflow_used}\n\n"
            + evidence_block
            + ("\n\n**Approval Required:** Sensitive containment actions must be approved in the Human Approval Center." if approval_required else "")
            + f"\n\n**Scope & Limitations:** {' '.join(limitations)}"
        )

        meta = {
            "workflow": workflow_used,
            "llm_mode": llm_mode,
            "tool_calls": tool_calls,
            "references": sorted(set(references)),
            "limitations": limitations,
            "approval_required": approval_required,
            "evidence_summary": evidence_lines[:6],
        }
        assistant_msg = self.repo.add_copilot_message("assistant", answer_text, meta)
        self.repo.record_audit(
            incident_id=references[0] if references else "COPILOT",
            actor=actor,
            decision="COPILOT_QUERY",
            note=f"{workflow_used}: {clean_q[:80]}",
        )
        return assistant_msg
