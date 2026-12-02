"""Central Multi-Agent Orchestrator for CYBERSHIELD AI (LangGraph-compatible)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
import threading
from typing import Any, Callable, TypedDict

from .agents import (
    IncidentResponseAgent,
    LogMonitorAgent,
    PhishingAnalysisAgent,
    ThreatIntelAgent,
    VulnerabilityRiskAgent,
)
from .llm_client import GeminiReasoningClient
from .models import (
    AgentMessage,
    AgentStepTrace,
    IncidentRecord,
    InvestigationRecord,
    MemoryEntry,
    MitreMapping,
    PhishingSubmission,
    RecommendedAction,
    SecurityEvent,
    TriageSummary,
    new_id,
    utc_now_iso,
)


class InvestigationCancelledError(RuntimeError):
    """Raised when an operator cancels an active investigation."""


class CyberShieldState(TypedDict, total=False):
    """Shared typed graph state passed between CYBERSHIELD AI agents."""

    investigation_id: str
    scenario_title: str
    events: list[SecurityEvent]
    phishing_submission: PhishingSubmission | None
    is_simulated: bool
    # Intermediate agent outputs
    log_result: dict[str, Any]
    phishing_result: dict[str, Any]
    intel_result: dict[str, Any]
    risk_result: dict[str, Any]
    response_result: dict[str, Any]
    traces: list[AgentStepTrace]
    messages: list[AgentMessage]
    task_history: list[dict[str, Any]]
    conflicts: list[str]
    unresolved_questions: list[str]
    checkpoint_step: str
    incident: IncidentRecord


AGENT_CATALOG: list[dict[str, Any]] = [
    {
        "name": "LogMonitorAgent",
        "role": "Telemetry & Behavioral Anomaly Detection",
        "purpose": "Monitors auth, EDR, firewall, DNS, and cloud IAM logs for attack signatures, velocity spikes, and data exfiltration.",
        "tools": ["get_security_events", "search_logs"],
    },
    {
        "name": "PhishingAnalysisAgent",
        "role": "Email Authentication & Social Engineering Analysis",
        "purpose": "Evaluates SPF/DKIM/DMARC alignment, lookalike domains, embedded URLs, risky attachments, and lure language.",
        "tools": ["analyze_phishing_payload", "lookup_domain_reputation"],
    },
    {
        "name": "ThreatIntelAgent",
        "role": "IOC Enrichment & MITRE ATT&CK Correlation",
        "purpose": "Enriches IPs (GeoIP/ASN), domains, and SHA-256 hashes against threat feeds and maps behaviors to MITRE ATT&CK.",
        "tools": ["lookup_ip_reputation", "lookup_domain_reputation", "investigate_file_hash", "lookup_mitre_technique"],
    },
    {
        "name": "VulnerabilityRiskAgent",
        "role": "CVE, Posture & Multi-Factor Risk Prioritization",
        "purpose": "Correlates CVEs, missing patches, weak configs, exposed services, and asset criticality into a 0-100 risk score.",
        "tools": ["lookup_vulnerability", "lookup_asset"],
    },
    {
        "name": "IncidentResponseAgent",
        "role": "Explainable Synthesis & HITL Containment Planning",
        "purpose": "Builds attack timelines, executive narratives (Gemini or local), and least-disruptive HITL-gated containment playbooks.",
        "tools": ["lookup_incident", "generate_security_report", "get_audit_history"],
    },
]


class CyberShieldOrchestrator:
    """Coordinates specialized security agents through a stateful directed graph.

    Supports parallel stage-1 ingestion (LogMonitorAgent + PhishingAnalysisAgent),
    conditional routing, conflict detection, retries, timeouts, cancellation, and checkpoints.
    """

    def __init__(
        self,
        llm_client: GeminiReasoningClient | None = None,
        *,
        max_retries: int = 1,
        node_timeout_sec: float = 15.0,
    ) -> None:
        self.log_agent = LogMonitorAgent()
        self.phishing_agent = PhishingAnalysisAgent()
        self.intel_agent = ThreatIntelAgent()
        self.risk_agent = VulnerabilityRiskAgent()
        self.response_agent = IncidentResponseAgent(llm_client=llm_client)
        self.engine_mode = "langgraph" if self._langgraph_available() else "built-in-stategraph"
        self.max_retries = max_retries
        self.node_timeout_sec = node_timeout_sec
        self._cancel_lock = threading.Lock()
        self._cancelled_ids: set[str] = set()
        self._live_status_lock = threading.Lock()
        self._agent_runtime: dict[str, dict[str, Any]] = {
            item["name"]: {
                "status": "Idle",
                "current_task": "Awaiting telemetry or investigation dispatch",
                "last_execution": "",
                "last_duration_ms": 0,
                "tasks_completed": 0,
                "failures": 0,
            }
            for item in AGENT_CATALOG
        }

    @staticmethod
    def _langgraph_available() -> bool:
        try:
            import langgraph.graph  # type: ignore  # noqa: F401

            return True
        except Exception:
            return False

    def request_cancel(self, investigation_id: str) -> None:
        with self._cancel_lock:
            self._cancelled_ids.add(investigation_id)

    def _is_cancelled(self, investigation_id: str) -> bool:
        with self._cancel_lock:
            return investigation_id in self._cancelled_ids

    def get_agent_runtime_snapshot(self) -> list[dict[str, Any]]:
        with self._live_status_lock:
            out: list[dict[str, Any]] = []
            for meta in AGENT_CATALOG:
                rt = self._agent_runtime[meta["name"]]
                out.append({**meta, **rt})
            return out

    def _set_agent_runtime(
        self,
        agent_name: str,
        *,
        status: str,
        current_task: str,
        duration_ms: int | None = None,
        completed: bool = False,
        failed: bool = False,
    ) -> None:
        with self._live_status_lock:
            rt = self._agent_runtime[agent_name]
            rt["status"] = status
            rt["current_task"] = current_task
            if duration_ms is not None:
                rt["last_duration_ms"] = duration_ms
                rt["last_execution"] = utc_now_iso()
            if completed:
                rt["tasks_completed"] += 1
            if failed:
                rt["failures"] += 1

    def _execute_with_resilience(
        self,
        agent_name: str,
        task_label: str,
        fn: Callable[[], dict[str, Any]],
        investigation_id: str,
    ) -> tuple[dict[str, Any], int]:
        if self._is_cancelled(investigation_id):
            raise InvestigationCancelledError(f"Investigation {investigation_id} cancelled before {agent_name}")

        self._set_agent_runtime(agent_name, status="Running", current_task=task_label)
        attempts = 0
        last_exc: Exception | None = None
        while attempts <= self.max_retries:
            try:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    fut = pool.submit(fn)
                    res = fut.result(timeout=self.node_timeout_sec)
                trace: AgentStepTrace = res["trace"]
                trace.retries = attempts
                self._set_agent_runtime(
                    agent_name,
                    status="Completed",
                    current_task=f"Finished: {task_label}",
                    duration_ms=trace.duration_ms,
                    completed=True,
                )
                return res, attempts
            except FuturesTimeoutError as exc:
                last_exc = TimeoutError(f"{agent_name} timed out after {self.node_timeout_sec}s")
                attempts += 1
            except Exception as exc:
                last_exc = exc
                attempts += 1

        self._set_agent_runtime(
            agent_name,
            status="Failed",
            current_task=f"Error: {last_exc}",
            duration_ms=1,
            failed=True,
        )
        raise RuntimeError(f"{agent_name} failed after {attempts} attempt(s): {last_exc}") from last_exc

    def investigate(
        self,
        *,
        events: list[SecurityEvent] | None = None,
        phishing_submission: PhishingSubmission | None = None,
        title_hint: str = "",
    ) -> IncidentRecord:
        """Backward-compatible entrypoint returning IncidentRecord."""
        incident, _, _, _ = self.investigate_with_artifacts(
            events=events,
            phishing_submission=phishing_submission,
            title_hint=title_hint,
        )
        return incident

    def investigate_with_artifacts(
        self,
        *,
        events: list[SecurityEvent] | None = None,
        phishing_submission: PhishingSubmission | None = None,
        title_hint: str = "",
        objective: str = "",
        trigger_event_id: str = "",
        is_simulated: bool = False,
        investigation_id: str = "",
    ) -> tuple[IncidentRecord, InvestigationRecord, list[AgentMessage], list[MemoryEntry]]:
        """Execute full orchestrated workflow and return incident + investigation + collaboration + memory."""
        inv_id = investigation_id or new_id("INV")
        ev_list = events or []
        initial_state: CyberShieldState = {
            "investigation_id": inv_id,
            "scenario_title": title_hint,
            "events": ev_list,
            "phishing_submission": phishing_submission,
            "is_simulated": is_simulated,
            "traces": [],
            "messages": [],
            "task_history": [],
            "conflicts": [],
            "unresolved_questions": [],
            "checkpoint_step": "initialized",
        }

        if self.engine_mode == "langgraph":
            final_state = self._run_with_langgraph(initial_state)
        else:
            final_state = self._run_builtin_graph(initial_state)

        incident = final_state["incident"]
        incident.investigation_id = inv_id
        incident.is_simulated = is_simulated

        # Build InvestigationRecord
        ev_refs = [
            {"type": "IOC", "value": ioc, "source": "ThreatIntelAgent"}
            for ioc in incident.iocs
        ] + [
            {"type": "MITRE", "value": f"{m.technique_id} {m.technique_name}", "source": "ThreatIntelAgent"}
            for m in incident.mitre_mappings
        ] + [
            {"type": "CVE", "value": f"{v.cve_id} (CVSS {v.cvss_score})", "source": "VulnerabilityRiskAgent"}
            for v in incident.vulnerabilities
        ]

        findings = [tr.summary for tr in incident.agent_traces if tr.status != "SKIPPED"]
        inv_status = "AWAITING_APPROVAL" if incident.status == "AWAITING_APPROVAL" else "COMPLETED"
        investigation = InvestigationRecord(
            investigation_id=inv_id,
            trigger_event_id=trigger_event_id or (ev_list[0].event_id if ev_list else (phishing_submission.submission_id if phishing_submission else "")),
            incident_id=incident.incident_id,
            objective=objective or f"Investigate and correlate {incident.title}",
            status=inv_status,
            checkpoint_step=final_state.get("checkpoint_step", "incident_response"),
            agents_involved=[t.agent_name for t in incident.agent_traces if t.status != "SKIPPED"],
            task_history=final_state.get("task_history", []),
            evidence=ev_refs,
            findings=findings,
            conflicts=final_state.get("conflicts", []),
            unresolved_questions=final_state.get("unresolved_questions", []),
            confidence=round(
                max((t.confidence for t in incident.agent_traces if t.status != "SKIPPED"), default=0.5), 2
            ),
            risk_assessment={
                "risk_score": incident.risk_score,
                "severity": incident.severity,
                "methodology": "Documented multi-factor weighted score (behavioral/phishing + threat intel + MITRE + CVSS * asset weight)",
            },
            recommended_actions=[a.to_dict() for a in incident.recommended_actions],
            analyst_decision="AUTO_CLEARED" if incident.status == "CLOSED" else "PENDING_REVIEW",
            is_simulated=is_simulated,
        )

        # Build Working & Episodic Memory entries
        memories = [
            MemoryEntry(
                category="WORKING",
                investigation_id=inv_id,
                source="CyberShieldOrchestrator",
                title=f"Active Context: {incident.incident_id}",
                content=(
                    f"Assets: {', '.join(incident.affected_assets) or 'N/A'} | "
                    f"IOCs: {', '.join(incident.iocs) or 'None'} | "
                    f"Conflicts: {len(investigation.conflicts)}"
                ),
                tags=["working-context", incident.severity.lower()],
                access_role="ANALYST",
                retention_days=7,
                verified=False,
            ),
            MemoryEntry(
                category="EPISODIC",
                investigation_id=inv_id,
                source="IncidentResponseAgent",
                title=f"Case Summary: {incident.title}",
                content=incident.executive_summary,
                tags=[incident.category.lower(), incident.severity.lower()] + (["simulated"] if is_simulated else []),
                access_role="VIEWER",
                retention_days=90,
                verified=incident.status in {"CONTAINED", "CLOSED"},
            ),
        ]

        # Reset active agent statuses to Idle after pipeline finishes
        for meta in AGENT_CATALOG:
            self._set_agent_runtime(meta["name"], status="Idle", current_task="Ready for next investigation")

        return incident, investigation, final_state.get("messages", []), memories

    def _run_with_langgraph(self, state: CyberShieldState) -> CyberShieldState:
        from langgraph.graph import END, START, StateGraph  # type: ignore

        builder = StateGraph(CyberShieldState)
        builder.add_node("parallel_triage", self._node_parallel_ingest)
        builder.add_node("threat_intel", self._node_threat_intel)
        builder.add_node("vuln_risk", self._node_vuln_risk)
        builder.add_node("incident_response", self._node_incident_response)

        builder.add_edge(START, "parallel_triage")
        builder.add_edge("parallel_triage", "threat_intel")
        builder.add_edge("threat_intel", "vuln_risk")
        builder.add_edge("vuln_risk", "incident_response")
        builder.add_edge("incident_response", END)

        graph = builder.compile()
        return graph.invoke(state)

    def _run_builtin_graph(self, state: CyberShieldState) -> CyberShieldState:
        """Deterministic StateGraph runner with parallel stage-1 and sequential correlation."""
        for node_fn in (
            self._node_parallel_ingest,
            self._node_threat_intel,
            self._node_vuln_risk,
            self._node_incident_response,
        ):
            patch = node_fn(state)
            state.update(patch)
        return state

    # --- Graph Nodes ---

    def _node_parallel_ingest(self, state: CyberShieldState) -> dict[str, Any]:
        """Run LogMonitorAgent and PhishingAnalysisAgent in parallel when appropriate."""
        inv_id = state.get("investigation_id", "INV")
        events = state.get("events", [])
        phish = state.get("phishing_submission")

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_log = pool.submit(
                self._execute_with_resilience,
                "LogMonitorAgent",
                f"Analyze {len(events)} telemetry event(s)",
                lambda: self.log_agent.run(events),
                inv_id,
            )
            f_phish = pool.submit(
                self._execute_with_resilience,
                "PhishingAnalysisAgent",
                "Inspect phishing/email submission" if phish else "Conditional skip check (no email payload)",
                lambda: self.phishing_agent.run(phish),
                inv_id,
            )
            log_res, log_retries = f_log.result()
            phish_res, phish_retries = f_phish.result()

        log_res["trace"].tool_calls = ["get_security_events", "search_logs"]
        phish_res["trace"].tool_calls = ["analyze_phishing_payload", "lookup_domain_reputation"] if phish else []

        traces = list(state.get("traces", []))
        traces.extend([log_res["trace"], phish_res["trace"]])

        messages = list(state.get("messages", []))
        messages.append(
            AgentMessage(
                investigation_id=inv_id,
                sender="CyberShieldOrchestrator",
                recipient="LogMonitorAgent & PhishingAnalysisAgent",
                message_type="TASK_ASSIGNED",
                task_ref="parallel_triage",
                summary=f"Dispatched parallel ingestion ({len(events)} log events, phishing={'yes' if phish else 'no'}).",
            )
        )
        messages.append(
            AgentMessage(
                investigation_id=inv_id,
                sender="LogMonitorAgent",
                recipient="ThreatIntelAgent",
                message_type="EVIDENCE_HANDOFF",
                task_ref="log_monitor",
                summary=log_res["trace"].summary,
                evidence_refs=log_res["ips"] + log_res["hashes"] + log_res["cves"],
            )
        )
        if phish is not None:
            messages.append(
                AgentMessage(
                    investigation_id=inv_id,
                    sender="PhishingAnalysisAgent",
                    recipient="ThreatIntelAgent",
                    message_type="EVIDENCE_HANDOFF",
                    task_ref="phishing_analysis",
                    summary=phish_res["trace"].summary,
                    evidence_refs=phish_res["domains"],
                )
            )

        conflicts = list(state.get("conflicts", []))
        unresolved = list(state.get("unresolved_questions", []))
        if log_res["trace"].status == "CLEAR" and phish_res["is_phishing"]:
            msg = "Agent disagreement: PhishingAnalysisAgent flagged malicious lure while LogMonitorAgent observed normal/no host telemetry."
            conflicts.append(msg)
            unresolved.append("Confirm whether the recipient clicked the phishing link or entered credentials on an unmonitored device.")
            messages.append(
                AgentMessage(
                    investigation_id=inv_id,
                    sender="CyberShieldOrchestrator",
                    recipient="HumanAnalyst",
                    message_type="CONFLICT_FLAG",
                    task_ref="parallel_triage",
                    summary=msg,
                )
            )

        task_history = list(state.get("task_history", []))
        task_history.extend(
            [
                {"step": "log_monitor", "agent": "LogMonitorAgent", "status": log_res["trace"].status, "duration_ms": log_res["trace"].duration_ms, "retries": log_retries},
                {"step": "phishing_analysis", "agent": "PhishingAnalysisAgent", "status": phish_res["trace"].status, "duration_ms": phish_res["trace"].duration_ms, "retries": phish_retries},
            ]
        )

        return {
            "log_result": log_res,
            "phishing_result": phish_res,
            "traces": traces,
            "messages": messages,
            "conflicts": conflicts,
            "unresolved_questions": unresolved,
            "task_history": task_history,
            "checkpoint_step": "parallel_triage",
        }

    def _node_threat_intel(self, state: CyberShieldState) -> dict[str, Any]:
        inv_id = state.get("investigation_id", "INV")
        log_res = state["log_result"]
        phish_res = state["phishing_result"]
        merged_domains = sorted(set(log_res["domains"]) | set(phish_res["domains"]))

        res, retries = self._execute_with_resilience(
            "ThreatIntelAgent",
            f"Enrich {len(log_res['ips'])} IP(s), {len(merged_domains)} domain(s), {len(log_res.get('hashes', []))} hash(es)",
            lambda: self.intel_agent.run(
                events=state.get("events", []),
                ips=log_res["ips"],
                domains=merged_domains,
                hashes=log_res.get("hashes", []),
                log_signals=log_res["signals"],
                phishing_signals=phish_res["signals"],
                is_phishing=phish_res["is_phishing"],
            ),
            inv_id,
        )
        res["trace"].tool_calls = ["lookup_ip_reputation", "lookup_domain_reputation", "investigate_file_hash", "lookup_mitre_technique"]

        traces = list(state.get("traces", []))
        traces.append(res["trace"])

        messages = list(state.get("messages", []))
        messages.append(
            AgentMessage(
                investigation_id=inv_id,
                sender="ThreatIntelAgent",
                recipient="VulnerabilityRiskAgent",
                message_type="EVIDENCE_HANDOFF",
                task_ref="threat_intel",
                summary=res["trace"].summary,
                evidence_refs=res["iocs"] + [m.technique_id for m in res["mitre_mappings"]],
            )
        )

        conflicts = list(state.get("conflicts", []))
        unresolved = list(state.get("unresolved_questions", []))
        if res["iocs"] and log_res["trace"].status == "CLEAR" and not phish_res["is_phishing"]:
            msg = "Conflicting signals: ThreatIntelAgent matched malicious IOC(s) in events that LogMonitorAgent rated CLEAR."
            conflicts.append(msg)
            unresolved.append("Verify whether matched IOC traffic was blocked at perimeter or succeeded.")
            messages.append(
                AgentMessage(
                    investigation_id=inv_id,
                    sender="ThreatIntelAgent",
                    recipient="HumanAnalyst",
                    message_type="CONFLICT_FLAG",
                    task_ref="threat_intel",
                    summary=msg,
                    evidence_refs=res["iocs"],
                )
            )

        task_history = list(state.get("task_history", []))
        task_history.append({"step": "threat_intel", "agent": "ThreatIntelAgent", "status": res["trace"].status, "duration_ms": res["trace"].duration_ms, "retries": retries})

        return {
            "intel_result": res,
            "traces": traces,
            "messages": messages,
            "conflicts": conflicts,
            "unresolved_questions": unresolved,
            "task_history": task_history,
            "checkpoint_step": "threat_intel",
        }

    def _node_vuln_risk(self, state: CyberShieldState) -> dict[str, Any]:
        inv_id = state.get("investigation_id", "INV")
        log_res = state["log_result"]
        phish_res = state["phishing_result"]
        intel_res = state["intel_result"]

        res, retries = self._execute_with_resilience(
            "VulnerabilityRiskAgent",
            f"Assess {len(log_res['cves'])} CVE(s) and asset criticality",
            lambda: self.risk_agent.run(
                cves=log_res["cves"],
                affected_assets=log_res["affected_assets"],
                anomaly_score=log_res["anomaly_score"],
                phishing_score=phish_res["phishing_score"],
                intel_boost=intel_res["intel_boost"],
                mitre_mappings=intel_res["mitre_mappings"],
            ),
            inv_id,
        )
        res["trace"].tool_calls = ["lookup_vulnerability", "lookup_asset"]

        traces = list(state.get("traces", []))
        traces.append(res["trace"])

        messages = list(state.get("messages", []))
        messages.append(
            AgentMessage(
                investigation_id=inv_id,
                sender="VulnerabilityRiskAgent",
                recipient="IncidentResponseAgent",
                message_type="EVIDENCE_HANDOFF",
                task_ref="vuln_risk",
                summary=res["trace"].summary,
                evidence_refs=[v.cve_id for v in res["vulnerabilities"]],
            )
        )

        unresolved = list(state.get("unresolved_questions", []))
        if not res["vulnerabilities"] and res["severity"] in {"CRITICAL", "HIGH"}:
            unresolved.append("No CVE was explicitly attached to telemetry; verify asset patch state before closing.")

        task_history = list(state.get("task_history", []))
        task_history.append({"step": "vuln_risk", "agent": "VulnerabilityRiskAgent", "status": res["trace"].status, "duration_ms": res["trace"].duration_ms, "retries": retries})

        return {
            "risk_result": res,
            "traces": traces,
            "messages": messages,
            "unresolved_questions": unresolved,
            "task_history": task_history,
            "checkpoint_step": "vuln_risk",
        }

    def _node_incident_response(self, state: CyberShieldState) -> dict[str, Any]:
        inv_id = state.get("investigation_id", "INV")
        events = state.get("events", [])
        phish_sub = state.get("phishing_submission")
        log_res = state["log_result"]
        phish_res = state["phishing_result"]
        intel_res = state["intel_result"]
        risk_res = state["risk_result"]

        category = self._infer_category(phish_res["is_phishing"], intel_res["mitre_mappings"], risk_res["severity"])
        title = state.get("scenario_title") or self._derive_title(category, phish_sub, log_res["affected_assets"])
        all_signals = log_res["signals"] + phish_res["signals"] + intel_res["intel_hits"]

        affected_users = list(log_res["affected_users"])
        if phish_sub and phish_sub.recipient and phish_sub.recipient not in affected_users:
            affected_users.append(phish_sub.recipient)

        res, retries = self._execute_with_resilience(
            "IncidentResponseAgent",
            f"Synthesize response playbook for {risk_res['severity']} incident",
            lambda: self.response_agent.run(
                title=title,
                category=category,
                severity=risk_res["severity"],
                risk_score=risk_res["risk_score"],
                events=events,
                iocs=intel_res["iocs"],
                affected_assets=log_res["affected_assets"],
                affected_users=affected_users,
                mitre_mappings=intel_res["mitre_mappings"],
                vulnerabilities=risk_res["vulnerabilities"],
                all_signals=all_signals,
                is_phishing=phish_res["is_phishing"],
            ),
            inv_id,
        )
        res["trace"].tool_calls = ["lookup_incident", "generate_security_report"]

        traces = list(state.get("traces", []))
        traces.append(res["trace"])

        actions: list[RecommendedAction] = res["recommended_actions"]
        for act in actions:
            act.evidence_refs = list(dict.fromkeys(intel_res["iocs"] + [m.technique_id for m in intel_res["mitre_mappings"]]))

        has_pending = any(a.status == "PENDING" for a in actions)
        status = "AWAITING_APPROVAL" if has_pending else "CLOSED"

        messages = list(state.get("messages", []))
        messages.append(
            AgentMessage(
                investigation_id=inv_id,
                sender="IncidentResponseAgent",
                recipient="HumanAnalyst",
                message_type="REVIEW_REQUEST" if has_pending else "RESULT_PUBLISHED",
                task_ref="incident_response",
                summary=res["trace"].summary,
                evidence_refs=[a.action_id for a in actions],
            )
        )

        raw_events = [e.to_dict() for e in events]
        if phish_sub is not None:
            raw_events.insert(
                0,
                {
                    "event_id": phish_sub.submission_id,
                    "timestamp": utc_now_iso(),
                    "source": "email_gateway",
                    "host": "mail-relay-01",
                    "user": phish_sub.recipient or "unknown",
                    "action": "PHISHING_SUBMISSION",
                    "status": "ALERT" if phish_res["is_phishing"] else "INFO",
                    "details": f"From: {phish_sub.sender} | Subject: {phish_sub.subject}",
                },
            )

        total_inputs = len(events) + (1 if phish_sub is not None else 0)
        alerts_detected = len(log_res.get("suspicious_events", [])) + (1 if phish_res["is_phishing"] else 0)
        fp_filtered = max(0, total_inputs - alerts_detected)
        triage = TriageSummary(
            raw_events_count=total_inputs,
            alerts_detected=alerts_detected,
            false_positives_filtered=fp_filtered,
            grouped_into_incident=total_inputs > 1,
            classification=risk_res["severity"],
            rationale=(
                f"Triaged {total_inputs} raw telemetry/email signal(s): {alerts_detected} confirmed alert(s), "
                f"{fp_filtered} benign/noise event(s) filtered, grouped into 1 correlated {risk_res['severity']} incident."
            ),
        )

        incident = IncidentRecord(
            title=title,
            category=category,
            severity=risk_res["severity"],
            risk_score=risk_res["risk_score"],
            status=status,
            executive_summary=res["executive_summary"],
            explainability_notes=res["explainability_notes"],
            affected_assets=log_res["affected_assets"],
            affected_users=affected_users,
            iocs=intel_res["iocs"],
            threat_intel_enrichments=intel_res.get("enrichments", []),
            mitre_mappings=intel_res["mitre_mappings"],
            vulnerabilities=risk_res["vulnerabilities"],
            config_exposures=risk_res.get("config_exposures", []),
            triage_summary=triage,
            timeline=res["timeline"],
            recommended_actions=actions,
            agent_traces=traces,
            raw_events=raw_events,
            llm_mode=f"{res['llm_mode']} ({self.engine_mode})",
            is_simulated=bool(state.get("is_simulated", False)),
        )

        task_history = list(state.get("task_history", []))
        task_history.append({"step": "incident_response", "agent": "IncidentResponseAgent", "status": res["trace"].status, "duration_ms": res["trace"].duration_ms, "retries": retries})

        return {
            "response_result": res,
            "traces": traces,
            "messages": messages,
            "task_history": task_history,
            "checkpoint_step": "completed",
            "incident": incident,
        }

    @staticmethod
    def _infer_category(is_phishing: bool, mitre_mappings: list[MitreMapping], severity: str) -> str:
        tech_ids = {m.technique_id for m in mitre_mappings}
        if is_phishing and ({"T1078", "T1021"} & tech_ids):
            return "Phishing & Account Takeover"
        if is_phishing:
            return "Phishing / Social Engineering"
        if "T1486" in tech_ids or "T1041" in tech_ids:
            return "Ransomware Precursor / Exfiltration"
        if "T1110" in tech_ids:
            return "Credential Brute Force & Exploit Probe"
        if severity == "LOW":
            return "Authorized Baseline Activity"
        return "Multi-Agent Threat Detection"

    @staticmethod
    def _derive_title(category: str, phish_sub: PhishingSubmission | None, assets: list[str]) -> str:
        if phish_sub and phish_sub.subject:
            return f"{category}: {phish_sub.subject[:60]}"
        if assets:
            return f"{category} on {', '.join(assets[:2])}"
        return category
