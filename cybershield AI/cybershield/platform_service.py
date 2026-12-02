"""Unified Application Service Layer for CYBERSHIELD AI."""

from __future__ import annotations

from collections import defaultdict, deque
import re
import threading
import time
from typing import Any

from .config import settings
from .copilot import CyberShieldCopilot
from .knowledge_base import (
    ASSET_INVENTORY,
    CVE_CATALOG,
    MITRE_TECHNIQUES,
    THREAT_INTEL_DOMAINS,
    THREAT_INTEL_HASHES,
    THREAT_INTEL_IPS,
)
from .llm_client import GeminiReasoningClient
from .models import (
    AgentMessage,
    IncidentRecord,
    InvestigationRecord,
    MemoryEntry,
    NotificationItem,
    PhishingSubmission,
    SecurityEvent,
    new_id,
    utc_now_iso,
)
from .orchestrator import AGENT_CATALOG, CyberShieldOrchestrator
from .reports import REPORT_TYPES, generate_report
from .simulator import SCENARIOS, build_scenario
from .storage import IncidentRepository
from .tool_registry import ROLE_RANK, ToolRegistry


class PermissionDeniedError(PermissionError):
    """Raised when an operator role lacks permission for an action."""


class RateLimitExceededError(RuntimeError):
    """Raised when per-client API rate limit is exceeded."""


class CyberShieldService:
    """Application service facade shared by both built-in HTTP server and FastAPI."""

    def __init__(self, repo: IncidentRepository | None = None) -> None:
        self.repo = repo or IncidentRepository()
        self.llm = GeminiReasoningClient()
        self.orchestrator = CyberShieldOrchestrator(llm_client=self.llm)
        self.tools = ToolRegistry(self.repo)
        self.copilot = CyberShieldCopilot(
            repo=self.repo,
            tools=self.tools,
            orchestrator=self.orchestrator,
            llm=self.llm,
        )
        self._rate_lock = threading.Lock()
        self._rate_buckets: dict[str, deque[float]] = defaultdict(deque)

    # --- Security & RBAC Helpers ---

    def check_rate_limit(self, client_key: str) -> None:
        limit = int(self.repo.get_settings_map().get("rate_limit_rpm", "120") or 120)
        now = time.monotonic()
        with self._rate_lock:
            bucket = self._rate_buckets[client_key]
            while bucket and now - bucket[0] > 60.0:
                bucket.popleft()
            if len(bucket) >= max(20, limit):
                raise RateLimitExceededError("Rate limit exceeded. Please wait before retrying.")
            bucket.append(now)

    @staticmethod
    def require_role(actor_role: str, minimum_role: str) -> str:
        norm = (actor_role or "ANALYST").strip().upper()
        if norm not in ROLE_RANK:
            raise ValueError(f"Unsupported role: {actor_role}")
        if ROLE_RANK[norm] < ROLE_RANK[minimum_role]:
            raise PermissionDeniedError(f"Role '{norm}' requires '{minimum_role}' permission for this operation.")
        return norm

    # --- Core Health & Scenarios ---

    def health(self) -> dict[str, Any]:
        app_cfg = self.repo.get_settings_map()
        return {
            "status": "ok",
            "service": "CYBERSHIELD AI",
            "tagline": "Detect. Investigate. Collaborate. Decide. Defend.",
            "orchestrator_engine": self.orchestrator.engine_mode,
            "gemini_mode": "gemini-api" if self.llm.is_live else "hybrid-local",
            "gemini_model": self.llm.model,
            "environment": app_cfg.get("environment", "Simulation / Local Prototype"),
            "live_monitor_mode": app_cfg.get("live_monitor_mode", "SIMULATED_STREAM"),
            "database_backend": "postgresql-compatible-sqlite",
            "timestamp": utc_now_iso(),
        }

    def list_scenarios(self) -> list[dict[str, Any]]:
        return [{"scenario_id": sid, **meta} for sid, meta in SCENARIOS.items()]

    # --- Pipeline Execution & Persistence ---

    def _persist_pipeline_run(
        self,
        *,
        incident: IncidentRecord,
        investigation: Any,
        messages: list[Any],
        memories: list[MemoryEntry],
        events: list[SecurityEvent],
        phishing_submission: PhishingSubmission | None = None,
        is_simulated: bool = False,
    ) -> None:
        self.repo.save_incident(incident)
        self.repo.save_investigation(investigation)
        self.repo.save_agent_messages(messages)
        for mem in memories:
            self.repo.add_memory(mem)

        provider = "gemini-api" if self.llm.is_live else "hybrid-local"
        self.repo.save_execution_traces(
            investigation_id=investigation.investigation_id,
            incident_id=incident.incident_id,
            traces=[t.to_dict() for t in incident.agent_traces],
            provider=provider,
        )

        # Persist normalized security events for Live Threat Monitor
        event_rows: list[dict[str, Any]] = []
        susp_map = {}
        log_res_sig = next((t for t in incident.agent_traces if t.agent_name == "LogMonitorAgent"), None)
        base_conf = log_res_sig.confidence if log_res_sig else 0.5
        for ev in events:
            ev_dict = ev.to_dict()
            blob = f"{ev.action} {ev.status} {ev.details}".lower()
            is_susp = (
                ev.status.upper() in {"ALERT", "SUSPICIOUS", "BLOCKED", "FAILURE"}
                or any(k in blob for k in ("powershell", "brute", "lateral", "priv_esc", "beacon", "exfil", "exploit", "scan", "policy"))
            )
            ev_sev = incident.severity if is_susp else "LOW"
            ev_conf = base_conf if is_susp else 0.12
            explanation = (
                f"{ev.action or 'EVENT'} on {ev.host} ({ev.source}): {ev.details}"
            )
            ev_dict.update(
                {
                    "category": self._source_to_category(ev.source),
                    "severity": ev_sev,
                    "confidence": round(ev_conf, 2),
                    "explanation": explanation,
                    "investigation_status": "ESCALATED" if incident.severity in {"CRITICAL", "HIGH"} else "AUTO_CLEARED",
                    "assigned_to": incident.assigned_analyst,
                    "incident_id": incident.incident_id,
                    "is_simulated": is_simulated,
                    "analyst_notes": [],
                }
            )
            event_rows.append(ev_dict)

        if phishing_submission is not None:
            event_rows.append(
                {
                    "event_id": phishing_submission.submission_id,
                    "timestamp": utc_now_iso(),
                    "source": "email",
                    "category": "Email & Phishing",
                    "host": "mail-relay-01",
                    "user": phishing_submission.recipient or "unknown",
                    "source_ip": "0.0.0.0",
                    "dest_ip": "",
                    "action": "PHISHING_SUBMISSION",
                    "status": "ALERT" if incident.severity in {"CRITICAL", "HIGH", "MEDIUM"} else "INFO",
                    "severity": incident.severity,
                    "confidence": round(incident.risk_score / 100.0, 2),
                    "explanation": f"Email from {phishing_submission.sender} — {phishing_submission.subject}",
                    "investigation_status": "ESCALATED",
                    "assigned_to": incident.assigned_analyst,
                    "incident_id": incident.incident_id,
                    "is_simulated": is_simulated,
                    "analyst_notes": [],
                }
            )
        self.repo.save_events(event_rows)

        # Create notifications for critical/high detections and pending approvals
        if incident.severity in {"CRITICAL", "HIGH"}:
            self.repo.add_notification(
                NotificationItem(
                    category="INCIDENT",
                    severity=incident.severity,
                    title=f"{incident.severity} Incident Detected ({incident.incident_id})",
                    message=f"{incident.title} — Risk Score {incident.risk_score}/100",
                    incident_id=incident.incident_id,
                )
            )
        pending_acts = [a for a in incident.recommended_actions if a.status == "PENDING"]
        if pending_acts:
            self.repo.add_notification(
                NotificationItem(
                    category="APPROVAL",
                    severity="MEDIUM",
                    title=f"{len(pending_acts)} Defensive Action(s) Awaiting Approval",
                    message=f"Incident {incident.incident_id} staged containment actions for analyst sign-off.",
                    incident_id=incident.incident_id,
                )
            )

    @staticmethod
    def _source_to_category(source: str) -> str:
        s = (source or "").lower()
        if s in {"firewall", "dns"}:
            return "Network"
        if s in {"auth"}:
            return "Authentication"
        if s in {"edr"}:
            return "Endpoint"
        if s in {"cloud_iam", "cloud"}:
            return "Cloud"
        if s in {"email", "email_gateway"}:
            return "Email"
        return "Telemetry"

    def run_simulation(self, scenario_id: str) -> dict[str, Any]:
        if scenario_id not in SCENARIOS:
            raise ValueError(f"Unknown scenario_id: {scenario_id}")
        events, phishing, title = build_scenario(scenario_id)
        incident, inv, msgs, mems = self.orchestrator.investigate_with_artifacts(
            events=events,
            phishing_submission=phishing,
            title_hint=title,
            objective=f"Simulated Scenario: {title}",
            is_simulated=True,
        )
        self._persist_pipeline_run(
            incident=incident,
            investigation=inv,
            messages=msgs,
            memories=mems,
            events=events,
            phishing_submission=phishing,
            is_simulated=True,
        )
        return incident.to_dict()

    def ingest_logs(self, raw_events: list[dict[str, Any]], title_hint: str = "") -> dict[str, Any]:
        if not raw_events:
            raise ValueError("At least one security event is required.")
        events = [
            SecurityEvent(
                source=str(e.get("source", "auth")),
                host=str(e.get("host", "unknown-host")),
                user=str(e.get("user", "unknown")),
                source_ip=str(e.get("source_ip", "0.0.0.0")),
                dest_ip=str(e.get("dest_ip", "")),
                action=str(e.get("action", "")),
                status=str(e.get("status", "INFO")),
                details=self.llm.sanitize_untrusted_text(str(e.get("details", "")), 800),
                file_hash=str(e.get("file_hash", "")),
                cve_ids=[str(c) for c in e.get("cve_ids", [])],
                metadata=dict(e.get("metadata", {})),
            )
            for e in raw_events
        ]
        incident, inv, msgs, mems = self.orchestrator.investigate_with_artifacts(
            events=events,
            title_hint=title_hint,
            objective=title_hint or f"Investigate {len(events)} ingested telemetry event(s)",
            is_simulated=False,
        )
        self._persist_pipeline_run(
            incident=incident,
            investigation=inv,
            messages=msgs,
            memories=mems,
            events=events,
            is_simulated=False,
        )
        return incident.to_dict()

    def analyze_phishing(self, payload: dict[str, Any]) -> dict[str, Any]:
        sender = str(payload.get("sender", "")).strip()
        subject = str(payload.get("subject", "")).strip()
        body = str(payload.get("body", "")).strip()
        if not (sender or subject or body):
            raise ValueError("Provide at least sender, subject, or email body for phishing analysis.")

        submission = PhishingSubmission(
            sender=self.llm.sanitize_untrusted_text(sender, 200),
            reply_to=self.llm.sanitize_untrusted_text(str(payload.get("reply_to", "")), 200),
            recipient=self.llm.sanitize_untrusted_text(str(payload.get("recipient", "")), 200),
            subject=self.llm.sanitize_untrusted_text(subject, 250),
            body=self.llm.sanitize_untrusted_text(body, 2500),
            urls=[str(u) for u in payload.get("urls", []) if u],
            attachments=[str(a) for a in payload.get("attachments", []) if a],
            spf_result=str(payload.get("spf_result", "unknown")),
            dkim_result=str(payload.get("dkim_result", "unknown")),
            dmarc_result=str(payload.get("dmarc_result", "unknown")),
            reported_by_user=bool(payload.get("reported_by_user", False)),
        )
        incident, inv, msgs, mems = self.orchestrator.investigate_with_artifacts(
            events=[],
            phishing_submission=submission,
            title_hint=f"Phishing Analysis: {submission.subject[:55]}" if submission.subject else "",
            objective=f"Analyze suspicious phishing email from {submission.sender or 'unknown sender'}",
            is_simulated=False,
        )
        self._persist_pipeline_run(
            incident=incident,
            investigation=inv,
            messages=msgs,
            memories=mems,
            events=[],
            phishing_submission=submission,
            is_simulated=False,
        )
        return incident.to_dict()

    def seed_demo_if_empty(self) -> None:
        if not self.repo.list_incidents():
            self.run_simulation("phishing_to_lateral_movement")
            self.run_simulation("ssh_brute_force_cve")
            return

        # Backfill upgraded tables when opening a pre-existing cybershield.db
        existing_incidents = self.repo.list_incidents()
        if not self.repo.list_events(limit=1):
            for inc in existing_incidents:
                raw = inc.get("raw_events", [])
                ev_rows = []
                for idx, e in enumerate(raw):
                    ev_rows.append(
                        {
                            "event_id": e.get("event_id") or f"{inc['incident_id']}-E{idx+1}",
                            "timestamp": e.get("timestamp") or inc["created_at"],
                            "source": e.get("source", "auth"),
                            "category": self._source_to_category(e.get("source", "auth")),
                            "host": e.get("host", "unknown-host"),
                            "user": e.get("user", "unknown"),
                            "source_ip": e.get("source_ip", "0.0.0.0"),
                            "dest_ip": e.get("dest_ip", ""),
                            "action": e.get("action", "EVENT"),
                            "status": e.get("status", "INFO"),
                            "severity": inc.get("severity", "MEDIUM"),
                            "confidence": round(inc.get("risk_score", 50) / 100.0, 2),
                            "explanation": e.get("details", inc.get("title", "")),
                            "investigation_status": "ESCALATED",
                            "assigned_to": inc.get("assigned_analyst", "Unassigned"),
                            "incident_id": inc["incident_id"],
                            "is_simulated": bool(inc.get("is_simulated", True)),
                            "analyst_notes": [],
                        }
                    )
                self.repo.save_events(ev_rows)

        if not self.repo.list_investigations(limit=1):
            for inc in existing_incidents:
                inv_id = inc.get("investigation_id") or new_id("INV")
                traces = inc.get("agent_traces", [])
                inv = InvestigationRecord(
                    investigation_id=inv_id,
                    created_at=inc.get("created_at", utc_now_iso()),
                    updated_at=inc.get("updated_at", utc_now_iso()),
                    incident_id=inc["incident_id"],
                    trigger_event_id=(inc.get("raw_events") or [{}])[0].get("event_id", inc["incident_id"]),
                    objective=f"Investigate and correlate {inc.get('title', inc['incident_id'])}",
                    status="AWAITING_APPROVAL" if inc.get("status") == "AWAITING_APPROVAL" else "COMPLETED",
                    checkpoint_step="completed",
                    agents_involved=[t.get("agent_name", "") for t in traces if t.get("status") != "SKIPPED"],
                    task_history=[
                        {"step": t.get("agent_name", ""), "agent": t.get("agent_name", ""), "status": t.get("status", ""), "duration_ms": t.get("duration_ms", 1), "retries": 0}
                        for t in traces
                    ],
                    evidence=[{"type": "IOC", "value": ioc, "source": "ThreatIntelAgent"} for ioc in inc.get("iocs", [])],
                    findings=[t.get("summary", "") for t in traces if t.get("status") != "SKIPPED"],
                    confidence=round(max((t.get("confidence", 0.5) for t in traces), default=0.8), 2),
                    risk_assessment={"risk_score": inc.get("risk_score", 50), "severity": inc.get("severity", "MEDIUM")},
                    recommended_actions=inc.get("recommended_actions", []),
                    analyst_decision="PENDING_REVIEW" if inc.get("status") == "AWAITING_APPROVAL" else "RESOLVED",
                    is_simulated=bool(inc.get("is_simulated", True)),
                )
                self.repo.save_investigation(inv)
                self.repo.save_execution_traces(
                    investigation_id=inv_id,
                    incident_id=inc["incident_id"],
                    traces=traces,
                    provider="hybrid-local",
                )
                self.repo.save_agent_messages(
                    [
                        AgentMessage(
                            investigation_id=inv_id,
                            sender="CyberShieldOrchestrator",
                            recipient="Specialized AI Agents",
                            message_type="TASK_ASSIGNED",
                            task_ref="parallel_triage",
                            summary=f"Correlated investigation for {inc['incident_id']}",
                            evidence_refs=inc.get("iocs", []),
                        ),
                        AgentMessage(
                            investigation_id=inv_id,
                            sender="IncidentResponseAgent",
                            recipient="HumanAnalyst",
                            message_type="REVIEW_REQUEST" if inc.get("status") == "AWAITING_APPROVAL" else "RESULT_PUBLISHED",
                            task_ref="incident_response",
                            summary=inc.get("executive_summary", ""),
                            evidence_refs=[a.get("action_id", "") for a in inc.get("recommended_actions", [])],
                        ),
                    ]
                )
                self.repo.add_memory(
                    MemoryEntry(
                        category="EPISODIC",
                        investigation_id=inv_id,
                        source="IncidentResponseAgent",
                        title=f"Case Summary: {inc.get('title', inc['incident_id'])}",
                        content=inc.get("executive_summary", ""),
                        tags=[inc.get("severity", "MEDIUM").lower(), "backfilled"],
                        verified=inc.get("status") in {"CONTAINED", "CLOSED"},
                    )
                )
                if inc.get("severity") in {"CRITICAL", "HIGH"}:
                    self.repo.add_notification(
                        NotificationItem(
                            category="INCIDENT",
                            severity=inc["severity"],
                            title=f"{inc['severity']} Incident ({inc['incident_id']})",
                            message=f"{inc.get('title', '')} — Risk Score {inc.get('risk_score', 0)}/100",
                            incident_id=inc["incident_id"],
                        )
                    )

    # --- Executive SOC Overview ---

    def soc_overview(self, *, days: int = 30, severity: str = "ALL") -> dict[str, Any]:
        incidents = self.repo.list_incidents()
        events = self.repo.list_events(limit=1000)
        investigations = self.repo.list_investigations(limit=500)
        vuln_statuses = self.repo.get_vulnerability_statuses()
        traces = self.repo.list_execution_traces(limit=500)

        sev_filter = severity.strip().upper()
        if sev_filter and sev_filter != "ALL":
            incidents = [i for i in incidents if i.get("severity", "").upper() == sev_filter]
            events = [e for e in events if e.get("severity", "").upper() == sev_filter]

        active_threats = sum(
            1 for i in incidents if i.get("status") in {"ANALYZING", "AWAITING_APPROVAL"}
        )
        critical_incidents = sum(1 for i in incidents if i.get("severity") == "CRITICAL")
        high_alerts = sum(1 for e in events if e.get("severity") in {"CRITICAL", "HIGH"})
        active_investigations = sum(
            1 for inv in investigations if inv.get("status") in {"RUNNING", "QUEUED", "AWAITING_APPROVAL"}
        )

        # Unique CVEs & configuration exposures observed
        vuln_keys: set[str] = set()
        for inc in incidents:
            for v in inc.get("vulnerabilities", []):
                vuln_keys.add(f"{v['cve_id']}@{v['affected_asset']}")
            for c in inc.get("config_exposures", []):
                vuln_keys.add(f"{c['finding_type']}@{c['asset']}:{c['detail']}")

        agents = self.orchestrator.get_agent_runtime_snapshot()
        healthy_agents = sum(1 for a in agents if a["status"] != "Failed")

        # Distributions computed strictly from persisted data
        sev_dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        cat_dist: dict[str, int] = {}
        time_buckets: dict[str, dict[str, Any]] = {}
        resolution_dist: dict[str, int] = {}
        asset_risk: dict[str, int] = {asset: 0 for asset in ASSET_INVENTORY}

        for inc in incidents:
            s = inc.get("severity", "LOW")
            if s in sev_dist:
                sev_dist[s] += 1
            cat = inc.get("category", "Other")
            cat_dist[cat] = cat_dist.get(cat, 0) + 1
            st = inc.get("status", "ANALYZING")
            resolution_dist[st] = resolution_dist.get(st, 0) + 1
            bucket = inc.get("created_at", "")[:16].replace("T", " ")
            if bucket:
                b = time_buckets.setdefault(bucket, {"bucket": bucket, "incidents": 0, "avg_risk": 0, "_sum": 0})
                b["incidents"] += 1
                b["_sum"] += int(inc.get("risk_score", 0))
                b["avg_risk"] = round(b["_sum"] / b["incidents"], 1)
            for asset in inc.get("affected_assets", []):
                asset_risk[asset] = max(asset_risk.get(asset, 0), int(inc.get("risk_score", 0)))

        source_dist: dict[str, int] = {}
        for ev in events:
            src = ev.get("source", "unknown")
            source_dist[src] = source_dist.get(src, 0) + 1

        agent_dist: dict[str, int] = {a["name"]: 0 for a in AGENT_CATALOG}
        for tr in traces:
            ag = tr.get("agent_name", "")
            if ag in agent_dist:
                agent_dist[ag] += 1

        trend_series = sorted(
            [{k: v for k, v in b.items() if k != "_sum"} for b in time_buckets.values()],
            key=lambda x: x["bucket"],
        )[-12:]

        return {
            "filters": {"days": days, "severity": sev_filter or "ALL"},
            "data_source": "Persisted SQLite Telemetry & Explicitly Tagged Simulations",
            "kpis": {
                "total_security_events": len(events),
                "active_threats": active_threats,
                "critical_incidents": critical_incidents,
                "high_risk_alerts": high_alerts,
                "active_investigations": active_investigations,
                "vulnerabilities_detected": len(vuln_keys),
                "monitored_assets": len(ASSET_INVENTORY),
                "ai_agent_health": f"{healthy_agents}/{len(agents)} Healthy",
                "pending_approvals": self.repo.get_metrics()["pending_approvals"],
                "remediated_verified": sum(1 for v in vuln_statuses.values() if v["status"] == "VERIFIED_REMEDIATED"),
            },
            "charts": {
                "threat_activity_over_time": trend_series,
                "severity_distribution": [{"label": k, "count": v} for k, v in sev_dist.items()],
                "incident_classification": [{"label": k, "count": v} for k, v in sorted(cat_dist.items(), key=lambda x: x[1], reverse=True)],
                "security_event_sources": [{"label": k, "count": v} for k, v in sorted(source_dist.items(), key=lambda x: x[1], reverse=True)],
                "incident_resolution": [{"label": k, "count": v} for k, v in resolution_dist.items()],
                "agent_activity_distribution": [{"label": k, "count": v} for k, v in agent_dist.items()],
                "asset_risk_distribution": [{"label": k, "score": v} for k, v in sorted(asset_risk.items(), key=lambda x: x[1], reverse=True)],
            },
        }

    # --- Live Threat Monitor Event Actions ---

    def escalate_event(self, event_id: str, *, actor: str = "SOC-Analyst") -> dict[str, Any]:
        ev_rec = self.repo.get_event(event_id)
        if not ev_rec:
            raise ValueError(f"Security event not found: {event_id}")
        p = ev_rec.get("payload", {})
        sec_ev = SecurityEvent(
            event_id=ev_rec["event_id"],
            timestamp=ev_rec["timestamp"],
            source=ev_rec["source"],
            host=ev_rec["host"],
            user=ev_rec["user"],
            source_ip=ev_rec["source_ip"],
            dest_ip=ev_rec.get("dest_ip", ""),
            action=ev_rec["action"],
            status="ALERT",
            details=p.get("details") or ev_rec.get("explanation", ""),
            file_hash=p.get("file_hash", ""),
            cve_ids=p.get("cve_ids", []),
            metadata=p.get("metadata", {}),
        )
        inc, inv, msgs, mems = self.orchestrator.investigate_with_artifacts(
            events=[sec_ev],
            title_hint=f"Escalated Event {event_id}: {sec_ev.action} on {sec_ev.host}",
            objective=f"Analyst escalation for event {event_id}",
            trigger_event_id=event_id,
            is_simulated=ev_rec.get("is_simulated", False),
        )
        self._persist_pipeline_run(
            incident=inc,
            investigation=inv,
            messages=msgs,
            memories=mems,
            events=[sec_ev],
            is_simulated=ev_rec.get("is_simulated", False),
        )
        updated_ev = self.repo.update_event(
            event_id=event_id,
            investigation_status="ESCALATED",
            incident_id=inc.incident_id,
            note=f"Escalated to new incident {inc.incident_id}",
            actor=actor,
        )
        return {"event": updated_ev, "incident": inc.to_dict(), "investigation": inv.to_dict()}

    # --- Autonomous Investigation Engine ---

    def trigger_investigation(
        self,
        *,
        objective: str,
        event_id: str = "",
        incident_id: str = "",
        actor: str = "SOC-Analyst",
    ) -> dict[str, Any]:
        events: list[SecurityEvent] = []
        is_sim = False
        if event_id:
            ev = self.repo.get_event(event_id)
            if not ev:
                raise ValueError(f"Event not found: {event_id}")
            p = ev.get("payload", {})
            is_sim = bool(ev.get("is_simulated", False))
            events.append(
                SecurityEvent(
                    event_id=ev["event_id"],
                    timestamp=ev["timestamp"],
                    source=ev["source"],
                    host=ev["host"],
                    user=ev["user"],
                    source_ip=ev["source_ip"],
                    dest_ip=ev.get("dest_ip", ""),
                    action=ev["action"],
                    status=ev["status"],
                    details=p.get("details") or ev.get("explanation", ""),
                    file_hash=p.get("file_hash", ""),
                    cve_ids=p.get("cve_ids", []),
                    metadata=p.get("metadata", {}),
                )
            )
        elif incident_id:
            inc = self.repo.get_incident(incident_id)
            if not inc:
                raise ValueError(f"Incident not found: {incident_id}")
            is_sim = bool(inc.get("is_simulated", False))
            for r in inc.get("raw_events", []):
                events.append(
                    SecurityEvent(
                        source=r.get("source", "auth"),
                        host=r.get("host", "unknown-host"),
                        user=r.get("user", "unknown"),
                        source_ip=r.get("source_ip", "0.0.0.0"),
                        dest_ip=r.get("dest_ip", ""),
                        action=r.get("action", ""),
                        status=r.get("status", "ALERT"),
                        details=r.get("details", ""),
                        file_hash=r.get("file_hash", ""),
                        cve_ids=r.get("cve_ids", []),
                        metadata=r.get("metadata", {}),
                    )
                )
        else:
            raise ValueError("Specify an event_id or incident_id to initiate an investigation.")

        inc, inv, msgs, mems = self.orchestrator.investigate_with_artifacts(
            events=events,
            title_hint=objective[:72] if objective else "",
            objective=objective or f"Autonomous Investigation ({event_id or incident_id})",
            trigger_event_id=event_id or incident_id,
            is_simulated=is_sim,
        )
        self._persist_pipeline_run(
            incident=inc,
            investigation=inv,
            messages=msgs,
            memories=mems,
            events=events,
            is_simulated=is_sim,
        )
        self.repo.record_audit(
            incident_id=inc.incident_id,
            action_id=inv.investigation_id,
            actor=actor,
            decision="INVESTIGATION_TRIGGERED",
            note=inv.objective,
        )
        return {"investigation": inv.to_dict(), "incident": inc.to_dict()}

    def cancel_investigation(self, investigation_id: str, actor: str = "SOC-Analyst") -> dict[str, Any]:
        self.orchestrator.request_cancel(investigation_id)
        updated = self.repo.update_investigation_status(
            investigation_id=investigation_id,
            status="CANCELLED",
            actor=actor,
            note="Cancelled by operator",
        )
        if not updated:
            raise ValueError(f"Investigation not found: {investigation_id}")
        return updated

    def retry_investigation(self, investigation_id: str, actor: str = "SOC-Analyst") -> dict[str, Any]:
        existing = self.repo.get_investigation(investigation_id)
        if not existing:
            raise ValueError(f"Investigation not found: {investigation_id}")
        return self.trigger_investigation(
            objective=f"Retry: {existing.get('objective', '')}",
            incident_id=existing.get("incident_id", ""),
            event_id="" if existing.get("incident_id") else existing.get("trigger_event_id", ""),
            actor=actor,
        )

    # --- Agent Command Center, Observability & Evaluation ---

    def agents_status(self) -> dict[str, Any]:
        runtime = self.orchestrator.get_agent_runtime_snapshot()
        traces = self.repo.list_execution_traces(limit=200)
        by_agent: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for t in traces:
            by_agent[t["agent_name"]].append(t)

        for ag in runtime:
            hist = by_agent.get(ag["name"], [])
            ag["execution_history"] = hist[:10]
            if hist and not ag["last_execution"]:
                ag["last_execution"] = hist[0]["completed_at"]
                ag["last_duration_ms"] = hist[0]["duration_ms"]
            ag["total_persisted_runs"] = len(hist)
        return {
            "orchestrator_engine": self.orchestrator.engine_mode,
            "agents": runtime,
            "workflow_nodes": [
                "Security Event",
                "Event Analysis",
                "AI Orchestrator",
                "Investigation Planner",
                "Specialized AI Agents",
                "Evidence Collection",
                "Threat Correlation",
                "Risk Assessment",
                "Analyst Review",
                "Approved Response",
                "Audit Recording",
            ],
        }

    def evaluation_metrics(self) -> dict[str, Any]:
        traces = self.repo.list_execution_traces(limit=500)
        incidents = self.repo.list_incidents()
        investigations = self.repo.list_investigations(limit=500)

        total_traces = len(traces)
        failed_traces = sum(1 for t in traces if t["status"] in {"FAILED", "ERROR"})
        retries_total = sum(int(t.get("retries", 0)) for t in traces)
        avg_duration = round(sum(int(t["duration_ms"]) for t in traces) / total_traces, 1) if total_traces else 0.0

        total_actions = 0
        approved_actions = 0
        rejected_actions = 0
        for inc in incidents:
            for act in inc.get("recommended_actions", []):
                if act.get("requires_human_approval"):
                    total_actions += 1
                    if act.get("status") == "APPROVED":
                        approved_actions += 1
                    elif act.get("status") == "REJECTED":
                        rejected_actions += 1

        decided = approved_actions + rejected_actions
        acceptance_rate = round((approved_actions / decided) * 100, 1) if decided else None
        fp_total = sum(
            int((inc.get("triage_summary") or {}).get("false_positives_filtered", 0))
            for inc in incidents
        )
        completed_invs = sum(1 for inv in investigations if inv.get("status") in {"COMPLETED", "AWAITING_APPROVAL"})
        completeness_rate = round((completed_invs / len(investigations)) * 100, 1) if investigations else 0.0

        return {
            "note": "Computed directly from persisted execution traces, investigations, and analyst decisions (no automated model training claimed).",
            "task_success_rate_pct": round(((total_traces - failed_traces) / total_traces) * 100, 1) if total_traces else 100.0,
            "investigation_completion_pct": completeness_rate,
            "avg_execution_duration_ms": avg_duration,
            "tool_failure_rate_pct": round((failed_traces / total_traces) * 100, 1) if total_traces else 0.0,
            "retry_count": retries_total,
            "analyst_acceptance_rate_pct": acceptance_rate,
            "decided_actions_count": decided,
            "false_positives_filtered_total": fp_total,
            "total_traces": total_traces,
        }

    # --- Threat Intelligence Center ---

    def threat_intel_overview(self) -> dict[str, Any]:
        incidents = self.repo.list_incidents()
        observed_enrichments = [
            {**enr, "incident_id": inc["incident_id"], "timestamp": inc["created_at"]}
            for inc in incidents
            for enr in inc.get("threat_intel_enrichments", [])
        ]
        return {
            "source_notice": "Local CyberShield Threat Knowledge Base (Static/Simulated Threat Feeds)",
            "catalog_counts": {
                "malicious_ips": len(THREAT_INTEL_IPS),
                "malicious_domains": len(THREAT_INTEL_DOMAINS),
                "malware_hashes": len(THREAT_INTEL_HASHES),
            },
            "known_ips": [{"ip": k, **v} for k, v in THREAT_INTEL_IPS.items()],
            "known_domains": [{"domain": k, **v} for k, v in THREAT_INTEL_DOMAINS.items()],
            "known_hashes": [{"hash": k, **v} for k, v in THREAT_INTEL_HASHES.items()],
            "observed_enrichments": observed_enrichments[:50],
        }

    def threat_intel_lookup(self, indicator: str, indicator_type: str = "AUTO", actor: str = "SOC-Analyst") -> dict[str, Any]:
        val = indicator.strip()
        if not val:
            raise ValueError("Indicator value is required.")
        kind = indicator_type.strip().upper()
        if kind == "AUTO":
            if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", val):
                kind = "IP"
            elif re.fullmatch(r"[a-fA-F0-9]{64}", val):
                kind = "HASH"
            else:
                kind = "DOMAIN"

        if kind == "IP":
            res = self.tools.execute("lookup_ip_reputation", {"ip": val}, actor=actor)
        elif kind == "HASH":
            res = self.tools.execute("investigate_file_hash", {"hash": val}, actor=actor)
        else:
            res = self.tools.execute("lookup_domain_reputation", {"domain_or_url": val}, actor=actor)
        return res["result"]

    # --- Network Intelligence & Digital Twin ---

    def network_topology(self) -> dict[str, Any]:
        events = self.repo.list_events(limit=300)
        incidents = self.repo.list_incidents()

        asset_risk: dict[str, int] = {a: 10 for a in ASSET_INVENTORY}
        for inc in incidents:
            for a in inc.get("affected_assets", []):
                asset_risk[a] = max(asset_risk.get(a, 10), int(inc.get("risk_score", 20)))

        nodes = [
            {
                "id": asset_id,
                "label": asset_id,
                "role": meta["role"],
                "os": meta["os"],
                "criticality": meta["criticality"],
                "risk_score": asset_risk.get(asset_id, 10),
                "exposed_services": meta.get("exposed_services", []),
                "missing_patches_count": len(meta.get("missing_patches", [])),
                "type": "ASSET",
            }
            for asset_id, meta in ASSET_INVENTORY.items()
        ]

        edge_map: dict[tuple[str, str], dict[str, Any]] = {}
        external_nodes: dict[str, dict[str, Any]] = {}
        for ev in events:
            src = ev.get("source_ip") or "0.0.0.0"
            dst = ev.get("host") or "unknown-host"
            if src == "0.0.0.0":
                continue
            if src not in ASSET_INVENTORY and src not in external_nodes:
                intel = THREAT_INTEL_IPS.get(src)
                external_nodes[src] = {
                    "id": src,
                    "label": src,
                    "role": intel["actor"] if intel else "External/Subnet Endpoint",
                    "os": intel["geolocation"] if intel else "Network Peer",
                    "criticality": "CRITICAL" if intel else "LOW",
                    "risk_score": int(intel["confidence"] * 100) if intel else 25,
                    "type": "EXTERNAL_IP",
                }
            key = (src, dst)
            edge = edge_map.setdefault(
                key,
                {
                    "source": src,
                    "target": dst,
                    "count": 0,
                    "severity": ev.get("severity", "LOW"),
                    "actions": set(),
                    "suspicious": False,
                },
            )
            edge["count"] += 1
            if ev.get("action"):
                edge["actions"].add(ev["action"])
            if ev.get("severity") in {"CRITICAL", "HIGH", "MEDIUM"}:
                edge["suspicious"] = True
                edge["severity"] = ev["severity"]

        edges = [
            {
                "source": e["source"],
                "target": e["target"],
                "count": e["count"],
                "severity": e["severity"],
                "actions": sorted(e["actions"]),
                "suspicious": e["suspicious"],
            }
            for e in edge_map.values()
        ]
        return {
            "data_notice": "Topology reflects ASSET_INVENTORY combined with persisted telemetry events (simulated scenarios tagged).",
            "nodes": nodes + list(external_nodes.values()),
            "edges": edges,
            "network_events": [e for e in events if e.get("source_ip") not in {"", "0.0.0.0"}][:50],
        }

    def simulate_digital_twin_impact(self, compromised_asset: str, scenario_kind: str = "LATERAL_MOVEMENT") -> dict[str, Any]:
        if compromised_asset not in ASSET_INVENTORY:
            raise ValueError(f"Unknown monitored asset: {compromised_asset}")
        meta = ASSET_INVENTORY[compromised_asset]
        adjacency = {
            "ws-hr-14": ["prod-auth-01", "web-edge-02"],
            "web-edge-02": ["prod-auth-01", "fin-db-01"],
            "prod-auth-01": ["fin-db-01", "dev-k8s-node-03", "ws-hr-14"],
            "fin-db-01": ["prod-auth-01"],
            "dev-k8s-node-03": ["web-edge-02"],
            "ws-student-07": ["web-edge-02"],
        }
        reachable = adjacency.get(compromised_asset, [])
        impact_score = min(99, int(round(60 * float(meta["weight"]) + 10 * len(reachable))))
        return {
            "is_simulated": True,
            "warning": "Digital Twin simulation only — zero actions executed on real infrastructure.",
            "source_asset": compromised_asset,
            "source_role": meta["role"],
            "scenario_kind": scenario_kind,
            "blast_radius_assets": [
                {
                    "asset": a,
                    "role": ASSET_INVENTORY[a]["role"],
                    "criticality": ASSET_INVENTORY[a]["criticality"],
                    "exposure_reason": f"Trust path / shared credentials from {compromised_asset}",
                }
                for a in reachable
                if a in ASSET_INVENTORY
            ],
            "estimated_impact_score": impact_score,
            "recommended_controls": [
                f"Micro-segment traffic between {compromised_asset} and {', '.join(reachable) or 'core servers'}",
                *[f"Remediate weak config: {c}" for c in meta.get("weak_configs", [])],
                *[f"Apply missing patch: {p}" for p in meta.get("missing_patches", [])],
            ],
        }

    # --- Vulnerability Management ---

    def vulnerabilities_overview(self) -> dict[str, Any]:
        statuses = self.repo.get_vulnerability_statuses()
        incidents = self.repo.list_incidents()

        observed_cves: dict[str, set[str]] = defaultdict(set)
        for inc in incidents:
            for v in inc.get("vulnerabilities", []):
                observed_cves[v["cve_id"]].add(inc["incident_id"])

        cves = []
        for cve_id, meta in CVE_CATALOG.items():
            key = f"CVE:{cve_id}"
            st = statuses.get(key, {})
            cves.append(
                {
                    "finding_key": key,
                    "cve_id": cve_id,
                    "title": meta["title"],
                    "cvss": meta["cvss"],
                    "severity": "CRITICAL" if meta["cvss"] >= 9.0 else ("HIGH" if meta["cvss"] >= 7.0 else "MEDIUM"),
                    "actively_exploited": meta["actively_exploited"],
                    "remediation": meta["remediation"],
                    "linked_incidents": sorted(observed_cves.get(cve_id, set())),
                    "status": st.get("status", "OPEN"),
                    "updated_by": st.get("updated_by", ""),
                    "note": st.get("note", ""),
                }
            )

        posture_findings = []
        for asset, meta in ASSET_INVENTORY.items():
            for patch in meta.get("missing_patches", []):
                key = f"PATCH:{asset}:{patch}"
                st = statuses.get(key, {})
                posture_findings.append(
                    {
                        "finding_key": key,
                        "asset": asset,
                        "criticality": meta["criticality"],
                        "finding_type": "MISSING_PATCH",
                        "detail": patch,
                        "remediation": f"Apply vendor security patch {patch}",
                        "status": st.get("status", "OPEN"),
                        "note": st.get("note", ""),
                    }
                )
            for cfg in meta.get("weak_configs", []):
                key = f"CONFIG:{asset}:{cfg}"
                st = statuses.get(key, {})
                posture_findings.append(
                    {
                        "finding_key": key,
                        "asset": asset,
                        "criticality": meta["criticality"],
                        "finding_type": "WEAK_CONFIG",
                        "detail": cfg,
                        "remediation": f"Harden configuration: {cfg}",
                        "status": st.get("status", "OPEN"),
                        "note": st.get("note", ""),
                    }
                )
            for svc in meta.get("exposed_services", []):
                key = f"SERVICE:{asset}:{svc}"
                st = statuses.get(key, {})
                posture_findings.append(
                    {
                        "finding_key": key,
                        "asset": asset,
                        "criticality": meta["criticality"],
                        "finding_type": "EXPOSED_SERVICE",
                        "detail": svc,
                        "remediation": f"Restrict firewall ingress for {svc}",
                        "status": st.get("status", "OPEN"),
                        "note": st.get("note", ""),
                    }
                )
        return {
            "reference_notice": "Uses built-in CVE catalog & asset inventory baseline. Verification note required before marking VERIFIED_REMEDIATED.",
            "cves": sorted(cves, key=lambda x: x["cvss"], reverse=True),
            "posture_findings": posture_findings,
        }

    # --- MITRE ATT&CK Explorer ---

    def mitre_explorer(self) -> dict[str, Any]:
        incidents = self.repo.list_incidents()
        tech_incidents: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for inc in incidents:
            for m in inc.get("mitre_mappings", []):
                tech_incidents[m["technique_id"]].append(
                    {
                        "incident_id": inc["incident_id"],
                        "title": inc["title"],
                        "severity": inc["severity"],
                        "confidence": m["confidence"],
                        "evidence": m["evidence"],
                    }
                )

        techniques = []
        for tid, meta in MITRE_TECHNIQUES.items():
            obs = tech_incidents.get(tid, [])
            techniques.append(
                {
                    "technique_id": tid,
                    "name": meta["name"],
                    "tactic": meta["tactic"],
                    "description": meta["description"],
                    "is_subtechnique": "." in tid,
                    "parent_id": tid.split(".")[0] if "." in tid else tid,
                    "reference_url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
                    "observed_count": len(obs),
                    "related_incidents": obs,
                    "detection_rule": f"LogMonitorAgent + ThreatIntelAgent correlation rule for {tid}",
                }
            )
        return {
            "disclaimer": "MITRE ATT&CK mappings indicate heuristic/evidence alignment for analyst triage; mapping an alert does not confirm adversary execution without investigation.",
            "techniques": techniques,
        }

    # --- Approvals & Reports & Settings ---

    def list_approvals(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for inc in self.repo.list_incidents():
            for act in inc.get("recommended_actions", []):
                rows.append(
                    {
                        **act,
                        "incident_id": inc["incident_id"],
                        "incident_title": inc["title"],
                        "incident_severity": inc["severity"],
                        "risk_score": inc["risk_score"],
                        "is_simulated": inc.get("is_simulated", False),
                        "execution_mode": "SIMULATED_GATE (No live firewall/EDR credentials configured)",
                    }
                )
        return rows

    def build_report(
        self,
        *,
        report_type: str = "executive",
        severity: str = "ALL",
        date_from: str = "",
        date_to: str = "",
        incident_id: str = "",
        actor: str = "SOC-Analyst",
    ) -> dict[str, Any]:
        rpt = generate_report(
            self.repo,
            report_type=report_type,
            severity=severity,
            date_from=date_from,
            date_to=date_to,
            incident_id=incident_id,
        )
        self.repo.add_notification(
            NotificationItem(
                category="REPORT",
                severity="INFO",
                title=f"Report Ready: {rpt['title']}",
                message=f"Generated {rpt['report_id']} covering {len(rpt['source_references'])} incident(s).",
                incident_id=incident_id,
            )
        )
        self.repo.record_audit(
            incident_id=incident_id or "REPORT",
            action_id=rpt["report_id"],
            actor=actor,
            decision="REPORT_GENERATED",
            note=f"type={report_type}, severity={severity}",
        )
        return rpt

    def get_settings_view(self) -> dict[str, Any]:
        cfg = self.repo.get_settings_map()
        return {
            "application": {
                "service": "CYBERSHIELD AI",
                "host": settings.host,
                "port": settings.port,
                "database_path": settings.sqlite_path.name,
                "database_url_configured": bool(settings.database_url.strip()),
            },
            "ai_provider": {
                "gemini_api_configured": self.llm.is_live,
                "gemini_mode": "gemini-api" if self.llm.is_live else "hybrid-local",
                "gemini_model": self.llm.model,
                "orchestrator_engine": self.orchestrator.engine_mode,
            },
            "integrations": [
                {"name": "Built-in Threat Knowledge Base", "status": "ACTIVE (Local/Simulated)", "configured": True},
                {"name": "Google Gemini API", "status": "CONNECTED" if self.llm.is_live else "NOT_CONFIGURED (Using Hybrid-Local Fallback)", "configured": self.llm.is_live},
                {"name": "PostgreSQL External DB", "status": "CONFIGURED" if settings.database_url.strip() else "NOT_CONFIGURED (Using SQLite)", "configured": bool(settings.database_url.strip())},
                {"name": "Grafana Observability Export", "status": "READY (grafana/cybershield_dashboard.json)", "configured": True},
            ],
            "runtime_settings": cfg,
            "roles": [
                {"role": "ADMIN", "permissions": "Full configuration, settings, incident & approval governance, tool execution"},
                {"role": "ANALYST", "permissions": "Investigate events, approve/reject HITL actions, update incidents, run Copilot & reports"},
                {"role": "VIEWER", "permissions": "Read-only SOC visibility, metrics, threat intel lookup, audit log inspection"},
            ],
        }
