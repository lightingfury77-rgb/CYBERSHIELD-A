"""Optional FastAPI adapter for production deployment with uvicorn."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .config import BASE_DIR
from .models import MemoryEntry
from .platform_service import CyberShieldService, PermissionDeniedError, RateLimitExceededError
from .reports import REPORT_TYPES

try:
    from fastapi import FastAPI, Header, HTTPException, Request
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import FileResponse
    from fastapi.staticfiles import StaticFiles
    from pydantic import BaseModel

    service = CyberShieldService()
    service.seed_demo_if_empty()

    app = FastAPI(
        title="CYBERSHIELD AI",
        description="Agentic Cyber Threat Detection and Response Platform",
        version="0.2.0",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    assets_dir = BASE_DIR / "web" / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    class SimulateRequest(BaseModel):
        scenario_id: str = "phishing_to_lateral_movement"

    class LogIngestRequest(BaseModel):
        title: str = ""
        events: list[dict[str, Any]]

    class DecisionRequest(BaseModel):
        decision: str
        actor: str = "SOC-Analyst"
        note: str = ""

    def _ctx(request: Request, role: str | None, actor: str | None) -> tuple[str, str]:
        try:
            service.check_rate_limit(request.client.host if request.client else "local")
        except RateLimitExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        return (actor or "SOC-Analyst").strip(), (role or "ANALYST").strip().upper()

    def _enforce(role: str, minimum: str) -> None:
        try:
            service.require_role(role, minimum)
        except PermissionDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/")
    def dashboard() -> FileResponse:
        return FileResponse(Path(BASE_DIR / "web" / "index.html"))

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return service.health()

    @app.get("/api/scenarios")
    def scenarios() -> dict[str, Any]:
        return {"scenarios": service.list_scenarios()}

    @app.get("/api/soc/overview")
    def soc_overview(days: int = 30, severity: str = "ALL") -> dict[str, Any]:
        return service.soc_overview(days=days, severity=severity)

    @app.get("/api/events")
    def list_events(severity: str = "", source: str = "", status: str = "", q: str = "") -> dict[str, Any]:
        return {"events": service.repo.list_events(severity=severity, source=source, status=status, query=q)}

    @app.post("/api/events/{event_id}/review")
    def review_event(event_id: str, payload: dict[str, Any], request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        actor, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ANALYST")
        ev = service.repo.update_event(event_id=event_id, investigation_status=str(payload.get("status", "REVIEWED")), note=str(payload.get("note", "Reviewed")), actor=actor)
        if not ev:
            raise HTTPException(status_code=404, detail="Event not found")
        return ev

    @app.post("/api/events/{event_id}/note")
    def note_event(event_id: str, payload: dict[str, Any], request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        actor, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ANALYST")
        ev = service.repo.update_event(event_id=event_id, note=str(payload.get("note", "")), actor=actor)
        if not ev:
            raise HTTPException(status_code=404, detail="Event not found")
        return ev

    @app.post("/api/events/{event_id}/assign")
    def assign_event(event_id: str, payload: dict[str, Any], request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        actor, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ANALYST")
        ev = service.repo.update_event(event_id=event_id, assigned_to=str(payload.get("assigned_to", actor)), investigation_status="ASSIGNED", actor=actor)
        if not ev:
            raise HTTPException(status_code=404, detail="Event not found")
        return ev

    @app.post("/api/events/{event_id}/escalate", status_code=201)
    def escalate_event(event_id: str, request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        actor, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ANALYST")
        try:
            return service.escalate_event(event_id, actor=actor)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/simulate", status_code=201)
    def simulate(req: SimulateRequest, request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        _, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ANALYST")
        try:
            return service.run_simulation(req.scenario_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/ingest/logs", status_code=201)
    def ingest_logs(req: LogIngestRequest, request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        _, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ANALYST")
        try:
            return service.ingest_logs(req.events, title_hint=req.title)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/analyze/phishing", status_code=201)
    def analyze_phishing(payload: dict[str, Any], request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        _, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ANALYST")
        try:
            return service.analyze_phishing(payload)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/incidents")
    def list_incidents() -> dict[str, Any]:
        return {"incidents": service.repo.list_incidents()}

    @app.get("/api/incidents/{incident_id}")
    def get_incident(incident_id: str) -> dict[str, Any]:
        inc = service.repo.get_incident(incident_id)
        if inc is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return inc

    @app.post("/api/incidents/{incident_id}/update")
    @app.patch("/api/incidents/{incident_id}")
    def update_incident(incident_id: str, payload: dict[str, Any], request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        actor, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ANALYST")
        try:
            updated = service.repo.update_incident_meta(
                incident_id=incident_id,
                status=payload.get("status"),
                assigned_analyst=payload.get("assigned_analyst"),
                note=payload.get("note"),
                actor=str(payload.get("actor", actor)),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if updated is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return updated

    @app.post("/api/incidents/{incident_id}/actions/{action_id}/decision")
    def decide_action(incident_id: str, action_id: str, req: DecisionRequest, request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        _, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ANALYST")
        try:
            updated = service.repo.decide_action(
                incident_id=incident_id,
                action_id=action_id,
                decision=req.decision,
                actor=req.actor,
                note=req.note,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if updated is None:
            raise HTTPException(status_code=404, detail="Incident or action not found")
        return updated

    @app.get("/api/agents/status")
    def agents_status() -> dict[str, Any]:
        return service.agents_status()

    @app.get("/api/observability/traces")
    def observability_traces() -> dict[str, Any]:
        return {"traces": service.repo.list_execution_traces()}

    @app.get("/api/evaluation/metrics")
    def evaluation_metrics() -> dict[str, Any]:
        return service.evaluation_metrics()

    @app.get("/api/investigations")
    def list_investigations() -> dict[str, Any]:
        return {"investigations": service.repo.list_investigations()}

    @app.get("/api/investigations/{investigation_id}")
    def get_investigation(investigation_id: str) -> dict[str, Any]:
        inv = service.repo.get_investigation(investigation_id)
        if not inv:
            raise HTTPException(status_code=404, detail="Investigation not found")
        return inv

    @app.post("/api/investigations/trigger", status_code=201)
    def trigger_investigation(payload: dict[str, Any], request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        actor, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ANALYST")
        try:
            return service.trigger_investigation(
                objective=str(payload.get("objective", "")),
                event_id=str(payload.get("event_id", "")),
                incident_id=str(payload.get("incident_id", "")),
                actor=actor,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/investigations/{investigation_id}/cancel")
    def cancel_investigation(investigation_id: str, request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        actor, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ANALYST")
        return service.cancel_investigation(investigation_id, actor=actor)

    @app.post("/api/investigations/{investigation_id}/retry", status_code=201)
    def retry_investigation(investigation_id: str, request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        actor, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ANALYST")
        return service.retry_investigation(investigation_id, actor=actor)

    @app.get("/api/memory")
    def list_memory(category: str = "") -> dict[str, Any]:
        return {"memories": service.repo.list_memory(category=category)}

    @app.post("/api/memory", status_code=201)
    def add_memory(payload: dict[str, Any], request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        actor, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ANALYST")
        entry = MemoryEntry(
            category=str(payload.get("category", "KNOWLEDGE")).upper(),  # type: ignore[arg-type]
            source=actor,
            title=str(payload.get("title", "")),
            content=str(payload.get("content", "")),
            tags=[str(t) for t in payload.get("tags", [])],
            verified=bool(payload.get("verified", True)),
        )
        return service.repo.add_memory(entry)

    @app.get("/api/collaboration/messages")
    def collaboration_messages(investigation_id: str = "") -> dict[str, Any]:
        return {"messages": service.repo.list_agent_messages(investigation_id=investigation_id)}

    @app.get("/api/tools")
    def list_tools() -> dict[str, Any]:
        return {"tools": service.tools.list_tools(), "executions": service.repo.list_tool_executions(limit=40)}

    @app.post("/api/tools/{tool_name}/execute")
    def execute_tool(tool_name: str, payload: dict[str, Any], request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        actor, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        try:
            return service.tools.execute(tool_name, payload.get("params", {}), actor=actor, actor_role=role)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/copilot/history")
    def copilot_history() -> dict[str, Any]:
        return {"messages": service.repo.list_copilot_messages()}

    @app.post("/api/copilot/chat")
    def copilot_chat(payload: dict[str, Any], request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        actor, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ANALYST")
        return service.copilot.ask(str(payload.get("question", "")), actor=actor, actor_role=role)

    @app.get("/api/threat-intel")
    def threat_intel() -> dict[str, Any]:
        return service.threat_intel_overview()

    @app.post("/api/threat-intel/lookup")
    def threat_intel_lookup(payload: dict[str, Any], request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        actor, _ = _ctx(request, x_cybershield_role, x_cybershield_actor)
        return service.threat_intel_lookup(str(payload.get("indicator", "")), str(payload.get("type", "AUTO")), actor=actor)

    @app.get("/api/network/topology")
    def network_topology() -> dict[str, Any]:
        return service.network_topology()

    @app.post("/api/network/simulate-impact")
    def network_simulate(payload: dict[str, Any], request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        _, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ANALYST")
        return service.simulate_digital_twin_impact(str(payload.get("asset_id", "")), str(payload.get("scenario_kind", "LATERAL_MOVEMENT")))

    @app.get("/api/vulnerabilities")
    def vulnerabilities() -> dict[str, Any]:
        return service.vulnerabilities_overview()

    @app.post("/api/vulnerabilities/status")
    def vulnerability_status(payload: dict[str, Any], request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        actor, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ANALYST")
        return service.repo.set_vulnerability_status(
            finding_key=str(payload.get("finding_key", "")),
            cve_or_finding=str(payload.get("cve_or_finding", "")),
            asset=str(payload.get("asset", "")),
            status=str(payload.get("status", "IN_PROGRESS")),
            actor=actor,
            note=str(payload.get("note", "")),
        )

    @app.get("/api/approvals")
    def approvals() -> dict[str, Any]:
        return {"approvals": service.list_approvals()}

    @app.get("/api/mitre")
    def mitre() -> dict[str, Any]:
        return service.mitre_explorer()

    @app.get("/api/reports/types")
    def report_types() -> dict[str, Any]:
        return {"report_types": REPORT_TYPES}

    @app.post("/api/reports/generate", status_code=201)
    def generate_rep(payload: dict[str, Any], request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        actor, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ANALYST")
        return service.build_report(
            report_type=str(payload.get("report_type", "executive")),
            severity=str(payload.get("severity", "ALL")),
            date_from=str(payload.get("date_from", "")),
            date_to=str(payload.get("date_to", "")),
            incident_id=str(payload.get("incident_id", "")),
            actor=actor,
        )

    @app.get("/api/search")
    def search(q: str = "") -> dict[str, Any]:
        return service.repo.global_search(q)

    @app.get("/api/notifications")
    def notifications() -> dict[str, Any]:
        items = service.repo.list_notifications()
        return {"notifications": items, "unread_count": sum(1 for n in items if not n["read"])}

    @app.post("/api/notifications/{notification_id}/read")
    def mark_read(notification_id: str) -> dict[str, Any]:
        return {"ok": service.repo.mark_notification_read(notification_id)}

    @app.post("/api/notifications/read-all")
    def mark_all_read() -> dict[str, Any]:
        return {"marked_read": service.repo.mark_all_notifications_read()}

    @app.get("/api/settings")
    def get_settings() -> dict[str, Any]:
        return service.get_settings_view()

    @app.post("/api/settings")
    def update_settings(payload: dict[str, Any], request: Request, x_cybershield_role: str | None = Header(default=None), x_cybershield_actor: str | None = Header(default=None)) -> dict[str, Any]:
        actor, role = _ctx(request, x_cybershield_role, x_cybershield_actor)
        _enforce(role, "ADMIN")
        return {"runtime_settings": service.repo.update_settings_map(payload, actor=actor)}

    @app.get("/api/metrics")
    def metrics() -> dict[str, Any]:
        return service.repo.get_metrics()

    @app.get("/api/audit")
    def audit() -> dict[str, Any]:
        return {"audit_logs": service.repo.list_audit_logs()}

except ImportError:
    app = None  # FastAPI is optional; run.py uses built-in HTTP server when absent.
