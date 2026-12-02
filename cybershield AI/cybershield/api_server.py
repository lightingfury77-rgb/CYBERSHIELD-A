"""Zero-dependency HTTP/JSON API server and static SOC dashboard server."""

from __future__ import annotations

import json
import mimetypes
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .config import BASE_DIR, settings
from .models import MemoryEntry
from .platform_service import CyberShieldService, PermissionDeniedError, RateLimitExceededError
from .reports import REPORT_TYPES

__all__ = ["CyberShieldService", "create_http_server"]


def create_http_server(
    service: CyberShieldService | None = None,
    host: str | None = None,
    port: int | None = None,
) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer serving the SOC UI and REST API."""
    svc = service or CyberShieldService()
    web_root = (BASE_DIR / "web").resolve()
    assets_root = (web_root / "assets").resolve()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Keep console output clean

        def _actor_and_role(self) -> tuple[str, str]:
            actor = (self.headers.get("X-CyberShield-Actor") or "SOC-Analyst").strip() or "SOC-Analyst"
            role = (self.headers.get("X-CyberShield-Role") or "ANALYST").strip().upper() or "ANALYST"
            return actor, role

        def _send_json(self, status: int, data: Any) -> None:
            body = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_file(self, path: Path, content_type: str | None = None) -> None:
            content = path.read_bytes()
            ctype = content_type or mimetypes.guess_type(str(path))[0] or "application/octet-stream"
            if ctype.startswith("text/") or ctype == "application/javascript":
                ctype = f"{ctype}; charset=utf-8"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > 2_000_000:
                raise ValueError("Payload exceeds 2 MB limit.")
            if length <= 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8")
            return json.loads(raw) if raw.strip() else {}

        def _handle_exception(self, exc: Exception) -> None:
            if isinstance(exc, RateLimitExceededError):
                self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": str(exc)})
            elif isinstance(exc, (PermissionDeniedError, PermissionError)):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
            elif isinstance(exc, json.JSONDecodeError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON payload"})
            elif isinstance(exc, ValueError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            else:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-CyberShield-Role, X-CyberShield-Actor")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            try:
                svc.check_rate_limit(self.client_address[0] if self.client_address else "local")

                if path in {"/", "/index.html"}:
                    index_path = web_root / "index.html"
                    if index_path.exists():
                        self._send_file(index_path, "text/html")
                    else:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Dashboard not found"})
                    return

                if path.startswith("/assets/"):
                    rel = path[len("/assets/"):]
                    target = (assets_root / rel).resolve()
                    if assets_root not in target.parents or not target.is_file():
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Asset not found"})
                        return
                    self._send_file(target)
                    return

                if path == "/api/health":
                    self._send_json(HTTPStatus.OK, svc.health())
                    return
                if path == "/api/scenarios":
                    self._send_json(HTTPStatus.OK, {"scenarios": svc.list_scenarios()})
                    return
                if path == "/api/incidents":
                    self._send_json(HTTPStatus.OK, {"incidents": svc.repo.list_incidents()})
                    return
                if path == "/api/metrics":
                    self._send_json(HTTPStatus.OK, svc.repo.get_metrics())
                    return
                if path == "/api/audit":
                    self._send_json(HTTPStatus.OK, {"audit_logs": svc.repo.list_audit_logs()})
                    return
                if path == "/api/soc/overview":
                    days = int(qs.get("days", ["30"])[0] or 30)
                    sev = qs.get("severity", ["ALL"])[0]
                    self._send_json(HTTPStatus.OK, svc.soc_overview(days=days, severity=sev))
                    return
                if path == "/api/events":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "events": svc.repo.list_events(
                                severity=qs.get("severity", [""])[0],
                                source=qs.get("source", [""])[0],
                                status=qs.get("status", [""])[0],
                                query=qs.get("q", [""])[0],
                            )
                        },
                    )
                    return
                if path == "/api/agents/status":
                    self._send_json(HTTPStatus.OK, svc.agents_status())
                    return
                if path == "/api/observability/traces":
                    self._send_json(HTTPStatus.OK, {"traces": svc.repo.list_execution_traces()})
                    return
                if path == "/api/evaluation/metrics":
                    self._send_json(HTTPStatus.OK, svc.evaluation_metrics())
                    return
                if path == "/api/investigations":
                    self._send_json(HTTPStatus.OK, {"investigations": svc.repo.list_investigations()})
                    return
                if path == "/api/memory":
                    cat = qs.get("category", [""])[0]
                    self._send_json(HTTPStatus.OK, {"memories": svc.repo.list_memory(category=cat)})
                    return
                if path == "/api/collaboration/messages":
                    inv_id = qs.get("investigation_id", [""])[0]
                    self._send_json(HTTPStatus.OK, {"messages": svc.repo.list_agent_messages(investigation_id=inv_id)})
                    return
                if path == "/api/tools":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "tools": svc.tools.list_tools(),
                            "executions": svc.repo.list_tool_executions(limit=40),
                        },
                    )
                    return
                if path == "/api/copilot/history":
                    self._send_json(HTTPStatus.OK, {"messages": svc.repo.list_copilot_messages()})
                    return
                if path == "/api/threat-intel":
                    self._send_json(HTTPStatus.OK, svc.threat_intel_overview())
                    return
                if path == "/api/network/topology":
                    self._send_json(HTTPStatus.OK, svc.network_topology())
                    return
                if path == "/api/vulnerabilities":
                    self._send_json(HTTPStatus.OK, svc.vulnerabilities_overview())
                    return
                if path == "/api/approvals":
                    self._send_json(HTTPStatus.OK, {"approvals": svc.list_approvals()})
                    return
                if path == "/api/mitre":
                    self._send_json(HTTPStatus.OK, svc.mitre_explorer())
                    return
                if path == "/api/reports/types":
                    self._send_json(HTTPStatus.OK, {"report_types": REPORT_TYPES})
                    return
                if path == "/api/search":
                    q = qs.get("q", [""])[0]
                    self._send_json(HTTPStatus.OK, svc.repo.global_search(q))
                    return
                if path == "/api/notifications":
                    items = svc.repo.list_notifications()
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "notifications": items,
                            "unread_count": sum(1 for n in items if not n["read"]),
                        },
                    )
                    return
                if path == "/api/settings":
                    self._send_json(HTTPStatus.OK, svc.get_settings_view())
                    return

                m_inc = re.fullmatch(r"/api/incidents/([^/]+)", path)
                if m_inc:
                    inc = svc.repo.get_incident(m_inc.group(1))
                    if inc is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Incident not found"})
                    else:
                        self._send_json(HTTPStatus.OK, inc)
                    return

                m_inv = re.fullmatch(r"/api/investigations/([^/]+)", path)
                if m_inv:
                    inv = svc.repo.get_investigation(m_inv.group(1))
                    if inv is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Investigation not found"})
                    else:
                        self._send_json(HTTPStatus.OK, inv)
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})
            except Exception as exc:
                self._handle_exception(exc)

        def do_PATCH(self) -> None:  # noqa: N802
            self.do_POST()

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            actor, role = self._actor_and_role()
            try:
                svc.check_rate_limit(self.client_address[0] if self.client_address else "local")
                body = self._read_json()

                if path == "/api/simulate":
                    svc.require_role(role, "ANALYST")
                    scenario_id = str(body.get("scenario_id", "phishing_to_lateral_movement"))
                    inc = svc.run_simulation(scenario_id)
                    self._send_json(HTTPStatus.CREATED, inc)
                    return

                if path == "/api/ingest/logs":
                    svc.require_role(role, "ANALYST")
                    events = body.get("events", [])
                    title = str(body.get("title", ""))
                    inc = svc.ingest_logs(events, title_hint=title)
                    self._send_json(HTTPStatus.CREATED, inc)
                    return

                if path == "/api/analyze/phishing":
                    svc.require_role(role, "ANALYST")
                    inc = svc.analyze_phishing(body)
                    self._send_json(HTTPStatus.CREATED, inc)
                    return

                m_dec = re.fullmatch(r"/api/incidents/([^/]+)/actions/([^/]+)/decision", path)
                if m_dec:
                    svc.require_role(role, "ANALYST")
                    inc_id, act_id = m_dec.group(1), m_dec.group(2)
                    updated = svc.repo.decide_action(
                        incident_id=inc_id,
                        action_id=act_id,
                        decision=str(body.get("decision", "")),
                        actor=str(body.get("actor", actor)),
                        note=str(body.get("note", "")),
                    )
                    if updated is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Incident or action not found"})
                    else:
                        self._send_json(HTTPStatus.OK, updated)
                    return

                m_inc_upd = re.fullmatch(r"/api/incidents/([^/]+)(?:/update)?", path)
                if m_inc_upd:
                    svc.require_role(role, "ANALYST")
                    updated = svc.repo.update_incident_meta(
                        incident_id=m_inc_upd.group(1),
                        status=body.get("status"),
                        assigned_analyst=body.get("assigned_analyst"),
                        note=body.get("note"),
                        actor=str(body.get("actor", actor)),
                    )
                    if updated is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Incident not found"})
                    else:
                        self._send_json(HTTPStatus.OK, updated)
                    return

                m_ev_rev = re.fullmatch(r"/api/events/([^/]+)/review", path)
                if m_ev_rev:
                    svc.require_role(role, "ANALYST")
                    ev = svc.repo.update_event(
                        event_id=m_ev_rev.group(1),
                        investigation_status=str(body.get("status", "REVIEWED")),
                        note=str(body.get("note", "Marked reviewed by analyst")),
                        actor=actor,
                    )
                    if not ev:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Event not found"})
                    else:
                        self._send_json(HTTPStatus.OK, ev)
                    return

                m_ev_note = re.fullmatch(r"/api/events/([^/]+)/note", path)
                if m_ev_note:
                    svc.require_role(role, "ANALYST")
                    note_txt = str(body.get("note", "")).strip()
                    if not note_txt:
                        raise ValueError("Note text is required.")
                    ev = svc.repo.update_event(event_id=m_ev_note.group(1), note=note_txt, actor=actor)
                    if not ev:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Event not found"})
                    else:
                        self._send_json(HTTPStatus.OK, ev)
                    return

                m_ev_assign = re.fullmatch(r"/api/events/([^/]+)/assign", path)
                if m_ev_assign:
                    svc.require_role(role, "ANALYST")
                    ev = svc.repo.update_event(
                        event_id=m_ev_assign.group(1),
                        assigned_to=str(body.get("assigned_to", actor)),
                        investigation_status="ASSIGNED",
                        actor=actor,
                    )
                    if not ev:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Event not found"})
                    else:
                        self._send_json(HTTPStatus.OK, ev)
                    return

                m_ev_esc = re.fullmatch(r"/api/events/([^/]+)/escalate", path)
                if m_ev_esc:
                    svc.require_role(role, "ANALYST")
                    res = svc.escalate_event(m_ev_esc.group(1), actor=actor)
                    self._send_json(HTTPStatus.CREATED, res)
                    return

                if path == "/api/investigations/trigger":
                    svc.require_role(role, "ANALYST")
                    res = svc.trigger_investigation(
                        objective=str(body.get("objective", "")),
                        event_id=str(body.get("event_id", "")),
                        incident_id=str(body.get("incident_id", "")),
                        actor=actor,
                    )
                    self._send_json(HTTPStatus.CREATED, res)
                    return

                m_inv_cancel = re.fullmatch(r"/api/investigations/([^/]+)/cancel", path)
                if m_inv_cancel:
                    svc.require_role(role, "ANALYST")
                    self._send_json(HTTPStatus.OK, svc.cancel_investigation(m_inv_cancel.group(1), actor=actor))
                    return

                m_inv_retry = re.fullmatch(r"/api/investigations/([^/]+)/retry", path)
                if m_inv_retry:
                    svc.require_role(role, "ANALYST")
                    self._send_json(HTTPStatus.CREATED, svc.retry_investigation(m_inv_retry.group(1), actor=actor))
                    return

                if path == "/api/memory":
                    svc.require_role(role, "ANALYST")
                    title = str(body.get("title", "")).strip()
                    content = str(body.get("content", "")).strip()
                    if not title or not content:
                        raise ValueError("Memory title and content are required.")
                    cat = str(body.get("category", "KNOWLEDGE")).upper()
                    if cat not in {"WORKING", "EPISODIC", "KNOWLEDGE"}:
                        raise ValueError("Memory category must be WORKING, EPISODIC, or KNOWLEDGE.")
                    entry = MemoryEntry(
                        category=cat,  # type: ignore[arg-type]
                        source=actor,
                        title=title,
                        content=content,
                        tags=[str(t) for t in body.get("tags", [])],
                        verified=bool(body.get("verified", True)),
                    )
                    self._send_json(HTTPStatus.CREATED, svc.repo.add_memory(entry))
                    return

                m_tool = re.fullmatch(r"/api/tools/([^/]+)/execute", path)
                if m_tool:
                    res = svc.tools.execute(
                        m_tool.group(1),
                        body.get("params", {}),
                        actor=actor,
                        actor_role=role,
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/copilot/chat":
                    svc.require_role(role, "ANALYST")
                    msg = svc.copilot.ask(str(body.get("question", "")), actor=actor, actor_role=role)
                    self._send_json(HTTPStatus.OK, msg)
                    return

                if path == "/api/threat-intel/lookup":
                    res = svc.threat_intel_lookup(
                        str(body.get("indicator", "")),
                        str(body.get("type", "AUTO")),
                        actor=actor,
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/network/simulate-impact":
                    svc.require_role(role, "ANALYST")
                    res = svc.simulate_digital_twin_impact(
                        str(body.get("asset_id", "")),
                        str(body.get("scenario_kind", "LATERAL_MOVEMENT")),
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/vulnerabilities/status":
                    svc.require_role(role, "ANALYST")
                    res = svc.repo.set_vulnerability_status(
                        finding_key=str(body.get("finding_key", "")),
                        cve_or_finding=str(body.get("cve_or_finding", "")),
                        asset=str(body.get("asset", "")),
                        status=str(body.get("status", "IN_PROGRESS")),
                        actor=actor,
                        note=str(body.get("note", "")),
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/reports/generate":
                    svc.require_role(role, "ANALYST")
                    rpt = svc.build_report(
                        report_type=str(body.get("report_type", "executive")),
                        severity=str(body.get("severity", "ALL")),
                        date_from=str(body.get("date_from", "")),
                        date_to=str(body.get("date_to", "")),
                        incident_id=str(body.get("incident_id", "")),
                        actor=actor,
                    )
                    self._send_json(HTTPStatus.CREATED, rpt)
                    return

                if path == "/api/notifications/read-all":
                    count = svc.repo.mark_all_notifications_read()
                    self._send_json(HTTPStatus.OK, {"marked_read": count})
                    return

                m_ntf = re.fullmatch(r"/api/notifications/([^/]+)/read", path)
                if m_ntf:
                    ok = svc.repo.mark_notification_read(m_ntf.group(1))
                    self._send_json(HTTPStatus.OK, {"ok": ok})
                    return

                if path == "/api/settings":
                    svc.require_role(role, "ADMIN")
                    updated = svc.repo.update_settings_map(body, actor=actor)
                    self._send_json(HTTPStatus.OK, {"runtime_settings": updated})
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})
            except Exception as exc:
                self._handle_exception(exc)

    bind_host = host or settings.host
    bind_port = port if port is not None else settings.port
    return ThreadingHTTPServer((bind_host, bind_port), Handler)
