"""Persistence layer (SQLite default, PostgreSQL schema compatible)."""

from __future__ import annotations

from contextlib import closing, contextmanager
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterator

from .config import settings
from .models import (
    AgentMessage,
    IncidentRecord,
    InvestigationRecord,
    MemoryEntry,
    NotificationItem,
    new_id,
    utc_now_iso,
)


DEFAULT_KNOWLEDGE_MEMORY: list[dict[str, Any]] = [
    {
        "memory_id": "MEM-KB-001",
        "category": "KNOWLEDGE",
        "source": "CyberShield Security Policy Engine",
        "title": "Human-in-the-Loop Containment Policy",
        "content": (
            "Disruptive actions (BLOCK_IP, QUARANTINE_HOST, REVOKE_SESSION, BLOCK_DOMAIN, PATCH_ADVISORY) "
            "must pause in AWAITING_APPROVAL until an authorized SOC Analyst or Admin approves or rejects them."
        ),
        "tags": ["policy", "hitl", "governance"],
        "access_role": "VIEWER",
        "retention_days": 365,
        "verified": True,
    },
    {
        "memory_id": "MEM-KB-002",
        "category": "KNOWLEDGE",
        "source": "CyberShield Risk Methodology v2",
        "title": "Documented Multi-Factor Risk Scoring Formula",
        "content": (
            "Risk score (0-100) combines max(anomaly_score, phishing_score)*52 + intel_boost*20 + "
            "min(18, mitre_count*4.5) + (max_cvss/10)*15, multiplied by target asset criticality weight (0.90x-1.30x). "
            "CRITICAL>=80, HIGH>=60, MEDIUM>=35, LOW<35."
        ),
        "tags": ["risk", "methodology", "cve"],
        "access_role": "VIEWER",
        "retention_days": 365,
        "verified": True,
    },
    {
        "memory_id": "MEM-KB-003",
        "category": "KNOWLEDGE",
        "source": "SOC Incident Playbook SOP-14",
        "title": "Phishing to Lateral Movement Triage Playbook",
        "content": (
            "When SPF/DKIM/DMARC failures correlate with lookalike brand domains and subsequent SSO or PowerShell activity, "
            "revoke active SSO tokens, inspect lateral SSH/RDP hops, and isolate impacted endpoints pending forensic verification."
        ),
        "tags": ["playbook", "phishing", "lateral-movement"],
        "access_role": "ANALYST",
        "retention_days": 365,
        "verified": True,
    },
]


DEFAULT_APP_SETTINGS: dict[str, str] = {
    "environment": "Simulation / Local Prototype",
    "live_monitor_mode": "SIMULATED_STREAM",
    "rate_limit_rpm": "120",
    "memory_retention_days": "30",
    "require_approval_for_high_impact": "true",
    "log_level": "INFO",
    "active_orchestration_policy": "parallel-triage-with-conflict-check",
}


class IncidentRepository:
    """Thread-safe repository for incidents, events, investigations, memory, approvals, and audit logs."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or settings.sqlite_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    @contextmanager
    def _session(self) -> Iterator[sqlite3.Connection]:
        """Acquire the repository lock, open a transaction, and always close the connection."""
        with self._lock, closing(self._connect()) as conn, conn:
            yield conn

    def _init_schema(self) -> None:
        with self._session() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    assigned_analyst TEXT NOT NULL DEFAULT 'Unassigned',
                    investigation_id TEXT NOT NULL DEFAULT '',
                    is_simulated INTEGER NOT NULL DEFAULT 0,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    audit_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    action_id TEXT,
                    actor TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    note TEXT
                );

                CREATE TABLE IF NOT EXISTS security_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source TEXT NOT NULL,
                    category TEXT NOT NULL,
                    host TEXT NOT NULL,
                    user_name TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    dest_ip TEXT NOT NULL DEFAULT '',
                    action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence REAL NOT NULL DEFAULT 0.0,
                    explanation TEXT NOT NULL DEFAULT '',
                    investigation_status TEXT NOT NULL DEFAULT 'NEW',
                    assigned_to TEXT NOT NULL DEFAULT 'Unassigned',
                    incident_id TEXT NOT NULL DEFAULT '',
                    is_simulated INTEGER NOT NULL DEFAULT 0,
                    analyst_notes_json TEXT NOT NULL DEFAULT '[]',
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS investigations (
                    investigation_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    incident_id TEXT NOT NULL DEFAULT '',
                    trigger_event_id TEXT NOT NULL DEFAULT '',
                    objective TEXT NOT NULL,
                    status TEXT NOT NULL,
                    checkpoint_step TEXT NOT NULL DEFAULT '',
                    confidence REAL NOT NULL DEFAULT 0.0,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS agent_memory (
                    memory_id TEXT PRIMARY KEY,
                    category TEXT NOT NULL,
                    investigation_id TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL,
                    title TEXT NOT NULL,
                    content TEXT NOT NULL,
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    access_role TEXT NOT NULL DEFAULT 'ANALYST',
                    retention_days INTEGER NOT NULL DEFAULT 30,
                    verified INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS agent_messages (
                    message_id TEXT PRIMARY KEY,
                    investigation_id TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    message_type TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    task_ref TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'DELIVERED',
                    summary TEXT NOT NULL,
                    evidence_refs_json TEXT NOT NULL DEFAULT '[]'
                );

                CREATE TABLE IF NOT EXISTS execution_traces (
                    trace_id TEXT PRIMARY KEY,
                    investigation_id TEXT NOT NULL DEFAULT '',
                    incident_id TEXT NOT NULL DEFAULT '',
                    agent_name TEXT NOT NULL,
                    task_name TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    provider TEXT NOT NULL DEFAULT 'hybrid-local',
                    retries INTEGER NOT NULL DEFAULT 0,
                    error TEXT NOT NULL DEFAULT '',
                    tool_calls_json TEXT NOT NULL DEFAULT '[]',
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS notifications (
                    notification_id TEXT PRIMARY KEY,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    incident_id TEXT NOT NULL DEFAULT '',
                    is_read INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS vulnerability_status (
                    finding_key TEXT PRIMARY KEY,
                    cve_or_finding TEXT NOT NULL,
                    asset TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    updated_by TEXT NOT NULL DEFAULT 'System',
                    updated_at TEXT NOT NULL,
                    note TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS tool_executions (
                    execution_id TEXT PRIMARY KEY,
                    tool_name TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    status TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    timestamp TEXT NOT NULL,
                    summary TEXT NOT NULL DEFAULT '',
                    error TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS copilot_messages (
                    msg_id TEXT PRIMARY KEY,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS app_settings (
                    setting_key TEXT PRIMARY KEY,
                    setting_value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            # Safe migration for pre-existing incidents table
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(incidents)").fetchall()
            }
            if "assigned_analyst" not in cols:
                conn.execute(
                    "ALTER TABLE incidents ADD COLUMN assigned_analyst TEXT NOT NULL DEFAULT 'Unassigned'"
                )
            if "investigation_id" not in cols:
                conn.execute(
                    "ALTER TABLE incidents ADD COLUMN investigation_id TEXT NOT NULL DEFAULT ''"
                )
            if "is_simulated" not in cols:
                conn.execute(
                    "ALTER TABLE incidents ADD COLUMN is_simulated INTEGER NOT NULL DEFAULT 0"
                )

            # Seed Knowledge Memory defaults if absent
            for item in DEFAULT_KNOWLEDGE_MEMORY:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO agent_memory (
                        memory_id, category, investigation_id, source, title, content,
                        tags_json, access_role, retention_days, verified, created_at
                    ) VALUES (?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item["memory_id"],
                        item["category"],
                        item["source"],
                        item["title"],
                        item["content"],
                        json.dumps(item["tags"]),
                        item["access_role"],
                        item["retention_days"],
                        1 if item["verified"] else 0,
                        utc_now_iso(),
                    ),
                )

            # Seed App Settings defaults if absent
            now = utc_now_iso()
            for k, v in DEFAULT_APP_SETTINGS.items():
                conn.execute(
                    "INSERT OR IGNORE INTO app_settings (setting_key, setting_value, updated_at) VALUES (?, ?, ?)",
                    (k, v, now),
                )

    def record_audit(
        self,
        *,
        incident_id: str,
        actor: str,
        decision: str,
        note: str = "",
        action_id: str | None = None,
    ) -> None:
        with self._session() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (audit_id, timestamp, incident_id, action_id, actor, decision, note)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (new_id("AUD"), utc_now_iso(), incident_id, action_id, actor, decision, note),
            )

    def save_incident(self, incident: IncidentRecord) -> None:
        payload = json.dumps(incident.to_dict())
        with self._session() as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, created_at, updated_at, title, category,
                    severity, risk_score, status, assigned_analyst, investigation_id,
                    is_simulated, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    updated_at = excluded.updated_at,
                    title = excluded.title,
                    category = excluded.category,
                    severity = excluded.severity,
                    risk_score = excluded.risk_score,
                    status = excluded.status,
                    assigned_analyst = excluded.assigned_analyst,
                    investigation_id = excluded.investigation_id,
                    is_simulated = excluded.is_simulated,
                    payload_json = excluded.payload_json
                """,
                (
                    incident.incident_id,
                    incident.created_at,
                    incident.updated_at,
                    incident.title,
                    incident.category,
                    incident.severity,
                    incident.risk_score,
                    incident.status,
                    incident.assigned_analyst,
                    incident.investigation_id,
                    1 if incident.is_simulated else 0,
                    payload,
                ),
            )
            conn.execute(
                """
                INSERT INTO audit_logs (audit_id, timestamp, incident_id, action_id, actor, decision, note)
                VALUES (?, ?, ?, NULL, ?, ?, ?)
                """,
                (
                    new_id("AUD"),
                    utc_now_iso(),
                    incident.incident_id,
                    "CyberShieldOrchestrator",
                    "INCIDENT_CREATED",
                    f"Severity={incident.severity}, RiskScore={incident.risk_score}, Simulated={incident.is_simulated}",
                ),
            )

    def list_incidents(self) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM incidents ORDER BY created_at DESC"
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self._session() as conn:
            row = conn.execute(
                "SELECT payload_json FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
        return json.loads(row["payload_json"]) if row else None

    def update_incident_meta(
        self,
        *,
        incident_id: str,
        status: str | None = None,
        assigned_analyst: str | None = None,
        note: str | None = None,
        actor: str = "SOC-Analyst",
    ) -> dict[str, Any] | None:
        valid_statuses = {"ANALYZING", "AWAITING_APPROVAL", "CONTAINED", "MONITORING", "CLOSED"}
        if status is not None and status.strip().upper() not in valid_statuses:
            raise ValueError(f"Invalid incident status: {status}")

        with self._session() as conn:
            row = conn.execute(
                "SELECT payload_json FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if not row:
                return None

            inc = json.loads(row["payload_json"])
            changes: list[str] = []
            if status is not None:
                norm_status = status.strip().upper()
                inc["status"] = norm_status
                changes.append(f"status->{norm_status}")
            if assigned_analyst is not None:
                inc["assigned_analyst"] = assigned_analyst.strip() or "Unassigned"
                changes.append(f"assigned->{inc['assigned_analyst']}")
            if note and note.strip():
                notes = list(inc.get("analyst_notes", []))
                notes.append(
                    {
                        "timestamp": utc_now_iso(),
                        "actor": actor,
                        "note": note.strip(),
                    }
                )
                inc["analyst_notes"] = notes
                changes.append("note_added")

            inc["updated_at"] = utc_now_iso()
            conn.execute(
                """
                UPDATE incidents
                SET updated_at = ?, status = ?, assigned_analyst = ?, payload_json = ?
                WHERE incident_id = ?
                """,
                (
                    inc["updated_at"],
                    inc["status"],
                    inc.get("assigned_analyst", "Unassigned"),
                    json.dumps(inc),
                    incident_id,
                ),
            )
            conn.execute(
                """
                INSERT INTO audit_logs (audit_id, timestamp, incident_id, action_id, actor, decision, note)
                VALUES (?, ?, ?, NULL, ?, ?, ?)
                """,
                (
                    new_id("AUD"),
                    utc_now_iso(),
                    incident_id,
                    actor,
                    "INCIDENT_UPDATED",
                    f"{', '.join(changes)}{(': ' + note.strip()) if note and note.strip() else ''}",
                ),
            )
            return inc

    def decide_action(
        self,
        *,
        incident_id: str,
        action_id: str,
        decision: str,  # APPROVED | REJECTED | REVIEW_REQUESTED
        actor: str = "SOC-Analyst",
        note: str = "",
    ) -> dict[str, Any] | None:
        decision_norm = decision.strip().upper()
        if decision_norm not in {"APPROVED", "REJECTED", "REVIEW_REQUESTED"}:
            raise ValueError("Decision must be APPROVED, REJECTED, or REVIEW_REQUESTED.")

        with self._session() as conn:
            row = conn.execute(
                "SELECT payload_json FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if not row:
                return None

            inc = json.loads(row["payload_json"])
            matched = False
            matched_act: dict[str, Any] | None = None
            for act in inc.get("recommended_actions", []):
                if act["action_id"] == action_id:
                    act["status"] = decision_norm
                    act["decided_by"] = actor
                    act["decided_at"] = utc_now_iso()
                    act["decision_note"] = note or f"{decision_norm} by {actor} (Simulated Execution)"
                    matched = True
                    matched_act = act
                    break

            if not matched:
                return None

            pending_left = any(
                a["status"] in {"PENDING", "REVIEW_REQUESTED"}
                for a in inc.get("recommended_actions", [])
            )
            approved_any = any(
                a["status"] == "APPROVED" for a in inc.get("recommended_actions", [])
            )
            if not pending_left:
                inc["status"] = "CONTAINED" if approved_any else "MONITORING"
            else:
                inc["status"] = "AWAITING_APPROVAL"
            inc["updated_at"] = utc_now_iso()

            conn.execute(
                """
                UPDATE incidents
                SET updated_at = ?, status = ?, payload_json = ?
                WHERE incident_id = ?
                """,
                (inc["updated_at"], inc["status"], json.dumps(inc), incident_id),
            )
            target_info = (
                f" [{matched_act['action_type']} -> {matched_act['target']}]"
                if matched_act
                else ""
            )
            conn.execute(
                """
                INSERT INTO audit_logs (audit_id, timestamp, incident_id, action_id, actor, decision, note)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    new_id("AUD"),
                    utc_now_iso(),
                    incident_id,
                    action_id,
                    actor,
                    decision_norm,
                    f"{note}{target_info}".strip(),
                ),
            )
            return inc

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_metrics(self) -> dict[str, Any]:
        incidents = self.list_incidents()
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        pending_approvals = 0
        mitre_counts: dict[str, int] = {}
        total_risk = 0

        for inc in incidents:
            sev = inc.get("severity", "LOW")
            if sev in severity_counts:
                severity_counts[sev] += 1
            total_risk += int(inc.get("risk_score", 0))
            for act in inc.get("recommended_actions", []):
                if act.get("status") in {"PENDING", "REVIEW_REQUESTED"}:
                    pending_approvals += 1
            for m in inc.get("mitre_mappings", []):
                key = f"{m['technique_id']} {m['technique_name']}"
                mitre_counts[key] = mitre_counts.get(key, 0) + 1

        return {
            "total_incidents": len(incidents),
            "pending_approvals": pending_approvals,
            "avg_risk_score": round(total_risk / len(incidents), 1) if incidents else 0.0,
            "severity_breakdown": severity_counts,
            "top_mitre_techniques": sorted(
                [{"technique": k, "count": v} for k, v in mitre_counts.items()],
                key=lambda x: x["count"],
                reverse=True,
            )[:8],
        }

    # --- Security Events (Live Threat Monitor) ---

    def save_events(self, events: list[dict[str, Any]]) -> None:
        if not events:
            return
        with self._session() as conn:
            for ev in events:
                conn.execute(
                    """
                    INSERT INTO security_events (
                        event_id, timestamp, source, category, host, user_name,
                        source_ip, dest_ip, action, status, severity, confidence,
                        explanation, investigation_status, assigned_to, incident_id,
                        is_simulated, analyst_notes_json, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(event_id) DO UPDATE SET
                        severity = excluded.severity,
                        confidence = excluded.confidence,
                        explanation = excluded.explanation,
                        investigation_status = excluded.investigation_status,
                        incident_id = excluded.incident_id,
                        payload_json = excluded.payload_json
                    """,
                    (
                        ev["event_id"],
                        ev["timestamp"],
                        ev.get("source", "auth"),
                        ev.get("category", ev.get("source", "auth")),
                        ev.get("host", "unknown-host"),
                        ev.get("user", "unknown"),
                        ev.get("source_ip", "0.0.0.0"),
                        ev.get("dest_ip", ""),
                        ev.get("action", ""),
                        ev.get("status", "INFO"),
                        ev.get("severity", "LOW"),
                        float(ev.get("confidence", 0.0)),
                        ev.get("explanation", ""),
                        ev.get("investigation_status", "NEW"),
                        ev.get("assigned_to", "Unassigned"),
                        ev.get("incident_id", ""),
                        1 if ev.get("is_simulated", False) else 0,
                        json.dumps(ev.get("analyst_notes", [])),
                        json.dumps(ev),
                    ),
                )

    def list_events(
        self,
        *,
        severity: str = "",
        source: str = "",
        status: str = "",
        query: str = "",
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if severity:
            clauses.append("UPPER(severity) = ?")
            params.append(severity.strip().upper())
        if source:
            src_norm = source.strip().lower()
            if src_norm == "suspicious":
                clauses.append("UPPER(severity) IN ('CRITICAL', 'HIGH', 'MEDIUM')")
            else:
                clauses.append("LOWER(source) = ?")
                params.append(src_norm)
        if status:
            clauses.append("UPPER(investigation_status) = ?")
            params.append(status.strip().upper())
        if query:
            q = f"%{query.strip().lower()}%"
            clauses.append(
                "(LOWER(event_id) LIKE ? OR LOWER(host) LIKE ? OR LOWER(source_ip) LIKE ? "
                "OR LOWER(user_name) LIKE ? OR LOWER(explanation) LIKE ? OR LOWER(action) LIKE ?)"
            )
            params.extend([q, q, q, q, q, q])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM security_events {where_sql} ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)
        with self._session() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        results: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["user"] = item.pop("user_name")
            item["is_simulated"] = bool(item["is_simulated"])
            item["analyst_notes"] = json.loads(item.pop("analyst_notes_json", "[]"))
            item["payload"] = json.loads(item.pop("payload_json", "{}"))
            results.append(item)
        return results

    def get_event(self, event_id: str) -> dict[str, Any] | None:
        with self._session() as conn:
            row = conn.execute(
                "SELECT * FROM security_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["user"] = item.pop("user_name")
        item["is_simulated"] = bool(item["is_simulated"])
        item["analyst_notes"] = json.loads(item.pop("analyst_notes_json", "[]"))
        item["payload"] = json.loads(item.pop("payload_json", "{}"))
        return item

    def update_event(
        self,
        *,
        event_id: str,
        investigation_status: str | None = None,
        assigned_to: str | None = None,
        note: str | None = None,
        incident_id: str | None = None,
        actor: str = "SOC-Analyst",
    ) -> dict[str, Any] | None:
        with self._session() as conn:
            row = conn.execute(
                "SELECT * FROM security_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            if not row:
                return None

            inv_status = investigation_status.strip().upper() if investigation_status else row["investigation_status"]
            assignee = assigned_to.strip() if assigned_to is not None else row["assigned_to"]
            inc_id = incident_id if incident_id is not None else row["incident_id"]
            notes = json.loads(row["analyst_notes_json"] or "[]")
            if note and note.strip():
                notes.append({"timestamp": utc_now_iso(), "actor": actor, "note": note.strip()})

            conn.execute(
                """
                UPDATE security_events
                SET investigation_status = ?, assigned_to = ?, incident_id = ?, analyst_notes_json = ?
                WHERE event_id = ?
                """,
                (inv_status, assignee or "Unassigned", inc_id, json.dumps(notes), event_id),
            )
            conn.execute(
                """
                INSERT INTO audit_logs (audit_id, timestamp, incident_id, action_id, actor, decision, note)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    new_id("AUD"),
                    utc_now_iso(),
                    inc_id or event_id,
                    event_id,
                    actor,
                    "EVENT_UPDATED",
                    f"Event {event_id}: status={inv_status}, assigned={assignee}",
                ),
            )
        return self.get_event(event_id)

    # --- Investigations ---

    def save_investigation(self, inv: InvestigationRecord) -> None:
        with self._session() as conn:
            conn.execute(
                """
                INSERT INTO investigations (
                    investigation_id, created_at, updated_at, incident_id, trigger_event_id,
                    objective, status, checkpoint_step, confidence, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(investigation_id) DO UPDATE SET
                    updated_at = excluded.updated_at,
                    incident_id = excluded.incident_id,
                    status = excluded.status,
                    checkpoint_step = excluded.checkpoint_step,
                    confidence = excluded.confidence,
                    payload_json = excluded.payload_json
                """,
                (
                    inv.investigation_id,
                    inv.created_at,
                    inv.updated_at,
                    inv.incident_id,
                    inv.trigger_event_id,
                    inv.objective,
                    inv.status,
                    inv.checkpoint_step,
                    inv.confidence,
                    json.dumps(inv.to_dict()),
                ),
            )

    def list_investigations(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM investigations ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def get_investigation(self, investigation_id: str) -> dict[str, Any] | None:
        with self._session() as conn:
            row = conn.execute(
                "SELECT payload_json FROM investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
        return json.loads(row["payload_json"]) if row else None

    def update_investigation_status(
        self,
        *,
        investigation_id: str,
        status: str,
        actor: str = "SOC-Analyst",
        note: str = "",
    ) -> dict[str, Any] | None:
        with self._session() as conn:
            row = conn.execute(
                "SELECT payload_json FROM investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            if not row:
                return None
            inv = json.loads(row["payload_json"])
            inv["status"] = status.strip().upper()
            inv["updated_at"] = utc_now_iso()
            if note:
                inv["analyst_decision"] = note
            conn.execute(
                """
                UPDATE investigations SET updated_at = ?, status = ?, payload_json = ?
                WHERE investigation_id = ?
                """,
                (inv["updated_at"], inv["status"], json.dumps(inv), investigation_id),
            )
            conn.execute(
                """
                INSERT INTO audit_logs (audit_id, timestamp, incident_id, action_id, actor, decision, note)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    new_id("AUD"),
                    utc_now_iso(),
                    inv.get("incident_id") or investigation_id,
                    investigation_id,
                    actor,
                    f"INVESTIGATION_{inv['status']}",
                    note or f"Investigation {investigation_id} marked {inv['status']}",
                ),
            )
            return inv

    # --- Agent Memory ---

    def add_memory(self, entry: MemoryEntry) -> dict[str, Any]:
        with self._session() as conn:
            conn.execute(
                """
                INSERT INTO agent_memory (
                    memory_id, category, investigation_id, source, title, content,
                    tags_json, access_role, retention_days, verified, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.memory_id,
                    entry.category,
                    entry.investigation_id,
                    entry.source,
                    entry.title,
                    entry.content,
                    json.dumps(entry.tags),
                    entry.access_role,
                    entry.retention_days,
                    1 if entry.verified else 0,
                    entry.created_at,
                ),
            )
        return entry.to_dict()

    def list_memory(self, category: str = "", limit: int = 100) -> list[dict[str, Any]]:
        with self._session() as conn:
            if category:
                rows = conn.execute(
                    "SELECT * FROM agent_memory WHERE UPPER(category) = ? ORDER BY created_at DESC LIMIT ?",
                    (category.strip().upper(), limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM agent_memory ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["tags"] = json.loads(item.pop("tags_json", "[]"))
            item["verified"] = bool(item["verified"])
            out.append(item)
        return out

    # --- Agent Collaboration Messages ---

    def save_agent_messages(self, messages: list[AgentMessage]) -> None:
        if not messages:
            return
        with self._session() as conn:
            for msg in messages:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO agent_messages (
                        message_id, investigation_id, sender, recipient, message_type,
                        timestamp, task_ref, status, summary, evidence_refs_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        msg.message_id,
                        msg.investigation_id,
                        msg.sender,
                        msg.recipient,
                        msg.message_type,
                        msg.timestamp,
                        msg.task_ref,
                        msg.status,
                        msg.summary,
                        json.dumps(msg.evidence_refs),
                    ),
                )

    def list_agent_messages(self, investigation_id: str = "", limit: int = 100) -> list[dict[str, Any]]:
        with self._session() as conn:
            if investigation_id:
                rows = conn.execute(
                    "SELECT * FROM agent_messages WHERE investigation_id = ? ORDER BY timestamp DESC LIMIT ?",
                    (investigation_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM agent_messages ORDER BY timestamp DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["evidence_refs"] = json.loads(item.pop("evidence_refs_json", "[]"))
            out.append(item)
        return out

    # --- Execution Traces & Observability ---

    def save_execution_traces(
        self,
        *,
        investigation_id: str,
        incident_id: str,
        traces: list[dict[str, Any]],
        provider: str,
    ) -> None:
        if not traces:
            return
        with self._session() as conn:
            for tr in traces:
                trace_id = tr.get("trace_id") or new_id("TRC")
                conn.execute(
                    """
                    INSERT OR REPLACE INTO execution_traces (
                        trace_id, investigation_id, incident_id, agent_name, task_name,
                        started_at, completed_at, duration_ms, status, provider,
                        retries, error, tool_calls_json, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        trace_id,
                        investigation_id,
                        incident_id,
                        tr.get("agent_name", "UnknownAgent"),
                        tr.get("summary", "Agent Task"),
                        tr.get("started_at", utc_now_iso()),
                        tr.get("completed_at", utc_now_iso()),
                        int(tr.get("duration_ms", 1)),
                        tr.get("status", "COMPLETE"),
                        provider,
                        int(tr.get("retries", 0)),
                        tr.get("error", ""),
                        json.dumps(tr.get("tool_calls", [])),
                        json.dumps(tr),
                    ),
                )

    def list_execution_traces(self, limit: int = 150) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM execution_traces ORDER BY started_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["tool_calls"] = json.loads(item.pop("tool_calls_json", "[]"))
            item["payload"] = json.loads(item.pop("payload_json", "{}"))
            out.append(item)
        return out

    # --- Notifications ---

    def add_notification(self, item: NotificationItem) -> dict[str, Any]:
        with self._session() as conn:
            conn.execute(
                """
                INSERT INTO notifications (
                    notification_id, category, severity, title, message,
                    incident_id, is_read, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item.notification_id,
                    item.category,
                    item.severity,
                    item.title,
                    item.message,
                    item.incident_id,
                    1 if item.read else 0,
                    item.created_at,
                ),
            )
        return item.to_dict()

    def list_notifications(self, limit: int = 60) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM notifications ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["read"] = bool(item.pop("is_read"))
            out.append(item)
        return out

    def mark_notification_read(self, notification_id: str) -> bool:
        with self._session() as conn:
            cur = conn.execute(
                "UPDATE notifications SET is_read = 1 WHERE notification_id = ?",
                (notification_id,),
            )
        return cur.rowcount > 0

    def mark_all_notifications_read(self) -> int:
        with self._session() as conn:
            cur = conn.execute("UPDATE notifications SET is_read = 1 WHERE is_read = 0")
        return cur.rowcount

    # --- Vulnerability Status Tracking ---

    def get_vulnerability_statuses(self) -> dict[str, dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute("SELECT * FROM vulnerability_status").fetchall()
        return {r["finding_key"]: dict(r) for r in rows}

    def set_vulnerability_status(
        self,
        *,
        finding_key: str,
        cve_or_finding: str,
        asset: str,
        status: str,
        actor: str = "SOC-Analyst",
        note: str = "",
    ) -> dict[str, Any]:
        norm_status = status.strip().upper()
        if norm_status not in {"OPEN", "IN_PROGRESS", "PATCH_PENDING_VERIFY", "VERIFIED_REMEDIATED"}:
            raise ValueError("Invalid vulnerability remediation status.")
        if norm_status == "VERIFIED_REMEDIATED" and not note.strip():
            raise ValueError("Verification note/evidence is required before marking VERIFIED_REMEDIATED.")
        now = utc_now_iso()
        with self._session() as conn:
            conn.execute(
                """
                INSERT INTO vulnerability_status (
                    finding_key, cve_or_finding, asset, status, updated_by, updated_at, note
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(finding_key) DO UPDATE SET
                    status = excluded.status,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at,
                    note = excluded.note
                """,
                (finding_key, cve_or_finding, asset, norm_status, actor, now, note),
            )
            conn.execute(
                """
                INSERT INTO audit_logs (audit_id, timestamp, incident_id, action_id, actor, decision, note)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    new_id("AUD"),
                    now,
                    asset,
                    finding_key,
                    actor,
                    f"VULN_{norm_status}",
                    f"{cve_or_finding} on {asset}: {note}".strip(),
                ),
            )
        return {
            "finding_key": finding_key,
            "cve_or_finding": cve_or_finding,
            "asset": asset,
            "status": norm_status,
            "updated_by": actor,
            "updated_at": now,
            "note": note,
        }

    # --- Tool Executions ---

    def record_tool_execution(
        self,
        *,
        tool_name: str,
        actor: str,
        actor_role: str,
        status: str,
        duration_ms: int,
        summary: str = "",
        error: str = "",
    ) -> dict[str, Any]:
        rec = {
            "execution_id": new_id("TLEX"),
            "tool_name": tool_name,
            "actor": actor,
            "actor_role": actor_role,
            "status": status,
            "duration_ms": duration_ms,
            "timestamp": utc_now_iso(),
            "summary": summary,
            "error": error,
        }
        with self._session() as conn:
            conn.execute(
                """
                INSERT INTO tool_executions (
                    execution_id, tool_name, actor, actor_role, status,
                    duration_ms, timestamp, summary, error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["execution_id"],
                    rec["tool_name"],
                    rec["actor"],
                    rec["actor_role"],
                    rec["status"],
                    rec["duration_ms"],
                    rec["timestamp"],
                    rec["summary"],
                    rec["error"],
                ),
            )
        return rec

    def list_tool_executions(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM tool_executions ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    # --- Copilot History ---

    def add_copilot_message(self, role: str, content: str, metadata: dict[str, Any] | None = None) -> dict[str, Any]:
        rec = {
            "msg_id": new_id("COP"),
            "role": role,
            "content": content,
            "timestamp": utc_now_iso(),
            "metadata": metadata or {},
        }
        with self._session() as conn:
            conn.execute(
                """
                INSERT INTO copilot_messages (msg_id, role, content, timestamp, metadata_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (rec["msg_id"], role, content, rec["timestamp"], json.dumps(rec["metadata"])),
            )
        return rec

    def list_copilot_messages(self, limit: int = 60) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM copilot_messages ORDER BY timestamp ASC LIMIT ?",
                (limit,),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["metadata"] = json.loads(item.pop("metadata_json", "{}"))
            out.append(item)
        return out

    # --- Settings ---

    def get_settings_map(self) -> dict[str, str]:
        with self._session() as conn:
            rows = conn.execute("SELECT setting_key, setting_value FROM app_settings").fetchall()
        return {r["setting_key"]: r["setting_value"] for r in rows}

    def update_settings_map(self, updates: dict[str, Any], actor: str = "Admin") -> dict[str, str]:
        allowed_keys = set(DEFAULT_APP_SETTINGS.keys())
        now = utc_now_iso()
        applied: list[str] = []
        with self._session() as conn:
            for k, v in updates.items():
                if k in allowed_keys:
                    conn.execute(
                        """
                        INSERT INTO app_settings (setting_key, setting_value, updated_at)
                        VALUES (?, ?, ?)
                        ON CONFLICT(setting_key) DO UPDATE SET
                            setting_value = excluded.setting_value,
                            updated_at = excluded.updated_at
                        """,
                        (k, str(v), now),
                    )
                    applied.append(f"{k}={v}")
            if applied:
                conn.execute(
                    """
                    INSERT INTO audit_logs (audit_id, timestamp, incident_id, action_id, actor, decision, note)
                    VALUES (?, ?, 'SYSTEM', NULL, ?, 'SETTINGS_UPDATED', ?)
                    """,
                    (new_id("AUD"), now, actor, ", ".join(applied)),
                )
        return self.get_settings_map()

    # --- Global Search ---

    def global_search(self, query: str) -> dict[str, Any]:
        q = query.strip().lower()
        if not q:
            return {"query": query, "results": []}

        results: list[dict[str, Any]] = []
        for inc in self.list_incidents():
            blob = json.dumps(inc).lower()
            if q in blob:
                results.append(
                    {
                        "type": "INCIDENT",
                        "id": inc["incident_id"],
                        "title": inc["title"],
                        "subtitle": f"{inc['severity']} · Risk {inc['risk_score']} · {inc['status']}",
                        "source": "incidents",
                        "route": "incidents",
                    }
                )
        for ev in self.list_events(query=query, limit=25):
            results.append(
                {
                    "type": "SECURITY_EVENT",
                    "id": ev["event_id"],
                    "title": f"{ev['action'] or 'EVENT'} on {ev['host']}",
                    "subtitle": f"{ev['source_ip']} · {ev['user']} · {ev['severity']}",
                    "source": "security_events",
                    "route": "monitor",
                    "incident_id": ev.get("incident_id", ""),
                }
            )
        return {"query": query, "results": results[:50]}
