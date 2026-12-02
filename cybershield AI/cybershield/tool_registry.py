"""Centralized Authorized AI Tool Registry for CYBERSHIELD AI."""

from __future__ import annotations

from dataclasses import dataclass
import time
from typing import Any, Callable
from urllib.parse import urlparse

from .agents.phishing_agent import PhishingAnalysisAgent
from .knowledge_base import (
    ASSET_INVENTORY,
    CVE_CATALOG,
    MITRE_TECHNIQUES,
    THREAT_INTEL_DOMAINS,
    THREAT_INTEL_HASHES,
    THREAT_INTEL_IPS,
)
from .models import PhishingSubmission
from .storage import IncidentRepository


ROLE_RANK = {"VIEWER": 1, "ANALYST": 2, "ADMIN": 3}


@dataclass(frozen=True)
class RegisteredTool:
    name: str
    description: str
    input_schema: dict[str, str]
    output_schema: dict[str, str]
    required_permission: str  # VIEWER | ANALYST | ADMIN
    handler: Callable[[dict[str, Any]], dict[str, Any]]

    def metadata(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema,
            "output_schema": self.output_schema,
            "required_permission": self.required_permission,
        }


class ToolRegistry:
    """Strict allowlisted tool interface; agents cannot execute arbitrary shell or OS commands."""

    def __init__(self, repo: IncidentRepository) -> None:
        self.repo = repo
        self._phishing_agent = PhishingAnalysisAgent()
        self._tools: dict[str, RegisteredTool] = {}
        self._register_defaults()

    def _register(self, tool: RegisteredTool) -> None:
        self._tools[tool.name] = tool

    def list_tools(self) -> list[dict[str, Any]]:
        history = self.repo.list_tool_executions(limit=200)
        stats: dict[str, dict[str, Any]] = {}
        for h in history:
            tname = h["tool_name"]
            st = stats.setdefault(tname, {"calls": 0, "failures": 0, "last_status": "IDLE", "last_run": ""})
            st["calls"] += 1
            if h["status"] != "SUCCESS":
                st["failures"] += 1
            if not st["last_run"]:
                st["last_run"] = h["timestamp"]
                st["last_status"] = h["status"]

        out: list[dict[str, Any]] = []
        for tool in self._tools.values():
            meta = tool.metadata()
            meta["stats"] = stats.get(
                tool.name, {"calls": 0, "failures": 0, "last_status": "READY", "last_run": ""}
            )
            out.append(meta)
        return out

    def execute(
        self,
        tool_name: str,
        params: dict[str, Any] | None = None,
        *,
        actor: str = "CyberShieldOrchestrator",
        actor_role: str = "ANALYST",
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        if tool_name not in self._tools:
            self.repo.record_tool_execution(
                tool_name=tool_name,
                actor=actor,
                actor_role=actor_role,
                status="FAILED",
                duration_ms=1,
                error=f"Unauthorized or unknown tool: {tool_name}",
            )
            raise ValueError(f"Unknown or unapproved tool: {tool_name}")

        tool = self._tools[tool_name]
        caller_rank = ROLE_RANK.get(actor_role.upper(), 0)
        req_rank = ROLE_RANK.get(tool.required_permission.upper(), 2)
        if caller_rank < req_rank:
            err = f"Permission denied: {actor_role} cannot execute {tool_name} (requires {tool.required_permission})"
            self.repo.record_tool_execution(
                tool_name=tool_name,
                actor=actor,
                actor_role=actor_role,
                status="DENIED",
                duration_ms=1,
                error=err,
            )
            raise PermissionError(err)

        try:
            result = tool.handler(params or {})
            duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
            self.repo.record_tool_execution(
                tool_name=tool_name,
                actor=actor,
                actor_role=actor_role,
                status="SUCCESS",
                duration_ms=duration_ms,
                summary=f"Executed {tool_name} successfully",
            )
            return {"tool": tool_name, "status": "SUCCESS", "duration_ms": duration_ms, "result": result}
        except Exception as exc:
            duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
            self.repo.record_tool_execution(
                tool_name=tool_name,
                actor=actor,
                actor_role=actor_role,
                status="FAILED",
                duration_ms=duration_ms,
                error=str(exc),
            )
            raise

    def _register_defaults(self) -> None:
        self._register(
            RegisteredTool(
                name="get_security_events",
                description="Retrieve normalized security telemetry events filtered by severity, source, or status.",
                input_schema={"severity": "optional string", "source": "optional string", "limit": "optional int"},
                output_schema={"count": "int", "events": "list[SecurityEvent]"},
                required_permission="VIEWER",
                handler=lambda p: {
                    "events": (
                        evs := self.repo.list_events(
                            severity=str(p.get("severity", "")),
                            source=str(p.get("source", "")),
                            status=str(p.get("status", "")),
                            limit=int(p.get("limit", 50) or 50),
                        )
                    ),
                    "count": len(evs),
                },
            )
        )
        self._register(
            RegisteredTool(
                name="search_logs",
                description="Search security events and logs by IP, host, user, action, or keyword.",
                input_schema={"query": "required string"},
                output_schema={"count": "int", "matches": "list[SecurityEvent]"},
                required_permission="VIEWER",
                handler=lambda p: {
                    "matches": (evs := self.repo.list_events(query=str(p.get("query", "")), limit=50)),
                    "count": len(evs),
                },
            )
        )
        self._register(
            RegisteredTool(
                name="lookup_asset",
                description="Inspect monitored asset metadata, criticality weight, missing patches, and exposed services.",
                input_schema={"asset_id": "optional string (omit for full inventory)"},
                output_schema={"assets": "dict | AssetMetadata"},
                required_permission="VIEWER",
                handler=self._tool_lookup_asset,
            )
        )
        self._register(
            RegisteredTool(
                name="lookup_incident",
                description="Retrieve full incident record or list active/historical incidents.",
                input_schema={"incident_id": "optional string"},
                output_schema={"incident": "IncidentRecord | list[IncidentRecord]"},
                required_permission="VIEWER",
                handler=self._tool_lookup_incident,
            )
        )
        self._register(
            RegisteredTool(
                name="lookup_ip_reputation",
                description="Query built-in CyberShield Threat Intel feed for IP reputation, geolocation, ASN, and tags.",
                input_schema={"ip": "required IPv4/IPv6 string"},
                output_schema={"ip": "string", "matched": "bool", "source": "string", "intel": "dict"},
                required_permission="VIEWER",
                handler=self._tool_lookup_ip,
            )
        )
        self._register(
            RegisteredTool(
                name="lookup_domain_reputation",
                description="Query built-in Threat Intel & lookalike detector for domain or URL reputation.",
                input_schema={"domain_or_url": "required string"},
                output_schema={"domain": "string", "reputation": "string", "source": "string"},
                required_permission="VIEWER",
                handler=self._tool_lookup_domain,
            )
        )
        self._register(
            RegisteredTool(
                name="investigate_file_hash",
                description="Inspect SHA-256 hash against built-in malware family threat knowledge base.",
                input_schema={"hash": "required sha256 hex string"},
                output_schema={"hash": "string", "matched": "bool", "source": "string"},
                required_permission="VIEWER",
                handler=self._tool_lookup_hash,
            )
        )
        self._register(
            RegisteredTool(
                name="lookup_vulnerability",
                description="Retrieve CVE details, CVSS score, active exploitation status, and remediation advice.",
                input_schema={"cve_id": "optional CVE string"},
                output_schema={"vulnerabilities": "dict"},
                required_permission="VIEWER",
                handler=self._tool_lookup_vuln,
            )
        )
        self._register(
            RegisteredTool(
                name="lookup_mitre_technique",
                description="Retrieve MITRE ATT&CK tactic, technique description, and observed incident mappings.",
                input_schema={"technique_id": "optional string e.g. T1566.002"},
                output_schema={"techniques": "dict"},
                required_permission="VIEWER",
                handler=self._tool_lookup_mitre,
            )
        )
        self._register(
            RegisteredTool(
                name="analyze_phishing_payload",
                description="Safely evaluate untrusted email sender, headers, URLs, and body without opening links.",
                input_schema={"sender": "string", "subject": "string", "body": "string", "spf_result": "string"},
                output_schema={"is_phishing": "bool", "phishing_score": "float", "signals": "list[str]"},
                required_permission="ANALYST",
                handler=self._tool_analyze_phishing,
            )
        )
        self._register(
            RegisteredTool(
                name="analyze_network_telemetry",
                description="Correlate network connections, source/destination IPs, and suspicious lateral traffic.",
                input_schema={"host": "optional string"},
                output_schema={"connections": "list", "suspicious_links": "int"},
                required_permission="VIEWER",
                handler=self._tool_network_telemetry,
            )
        )
        self._register(
            RegisteredTool(
                name="generate_security_report",
                description="Compile structured security posture or incident summary from persisted DB records.",
                input_schema={"report_type": "executive|incident|posture"},
                output_schema={"summary": "dict"},
                required_permission="ANALYST",
                handler=self._tool_generate_summary,
            )
        )
        self._register(
            RegisteredTool(
                name="get_audit_history",
                description="Retrieve immutable governance and HITL approval audit log entries.",
                input_schema={"limit": "optional int"},
                output_schema={"audit_logs": "list[AuditLog]"},
                required_permission="VIEWER",
                handler=lambda p: {"audit_logs": self.repo.list_audit_logs(limit=int(p.get("limit", 40) or 40))},
            )
        )

    def _tool_lookup_asset(self, p: dict[str, Any]) -> dict[str, Any]:
        asset_id = str(p.get("asset_id", "")).strip()
        if asset_id:
            return {"asset_id": asset_id, "found": asset_id in ASSET_INVENTORY, "data": ASSET_INVENTORY.get(asset_id)}
        return {"assets": ASSET_INVENTORY}

    def _tool_lookup_incident(self, p: dict[str, Any]) -> dict[str, Any]:
        inc_id = str(p.get("incident_id", "")).strip()
        if inc_id:
            inc = self.repo.get_incident(inc_id)
            return {"found": inc is not None, "incident": inc}
        incs = self.repo.list_incidents()
        return {"count": len(incs), "incidents": incs[:20]}

    def _tool_lookup_ip(self, p: dict[str, Any]) -> dict[str, Any]:
        ip = str(p.get("ip", "")).strip()
        if not ip:
            raise ValueError("Parameter 'ip' is required.")
        entry = THREAT_INTEL_IPS.get(ip)
        related_events = self.repo.list_events(query=ip, limit=25)
        return {
            "ioc_type": "IP",
            "value": ip,
            "matched": entry is not None,
            "reputation": entry["reputation"] if entry else "UNKNOWN (Not in Local Feed)",
            "confidence": entry["confidence"] if entry else 0.0,
            "details": entry or {},
            "historical_observations": len(related_events),
            "related_event_ids": [e["event_id"] for e in related_events[:10]],
            "source": "CyberShield Threat Knowledge Base (Local/Simulated Feed)",
            "verified": entry is not None,
        }

    def _tool_lookup_domain(self, p: dict[str, Any]) -> dict[str, Any]:
        raw = str(p.get("domain_or_url", "")).strip().lower()
        if not raw:
            raise ValueError("Parameter 'domain_or_url' is required.")
        domain = urlparse(raw).netloc.split(":")[0] if "://" in raw else raw.split("/")[0].split(":")[0]
        entry = THREAT_INTEL_DOMAINS.get(domain)
        lookalike = PhishingAnalysisAgent._detect_lookalike(domain)
        related_events = self.repo.list_events(query=domain, limit=25)
        reputation = (
            entry["reputation"]
            if entry
            else ("SUSPICIOUS (Brand Lookalike)" if lookalike else "UNKNOWN (Not in Local Feed)")
        )
        return {
            "ioc_type": "DOMAIN",
            "value": domain,
            "input": raw,
            "matched": entry is not None or lookalike is not None,
            "reputation": reputation,
            "lookalike_target": lookalike,
            "details": entry or {},
            "historical_observations": len(related_events),
            "source": "CyberShield Threat KB & Brand Lookalike Analyzer",
            "verified": entry is not None,
        }

    def _tool_lookup_hash(self, p: dict[str, Any]) -> dict[str, Any]:
        h = str(p.get("hash", "")).strip().lower()
        if not h:
            raise ValueError("Parameter 'hash' is required.")
        entry = THREAT_INTEL_HASHES.get(h)
        related_events = self.repo.list_events(query=h, limit=25)
        return {
            "ioc_type": "HASH",
            "value": h,
            "matched": entry is not None,
            "reputation": entry["reputation"] if entry else "UNKNOWN (Not in Local Malware KB)",
            "details": entry or {},
            "historical_observations": len(related_events),
            "source": "CyberShield Malware Hash Knowledge Base (Static/Simulated)",
            "verified": entry is not None,
        }

    def _tool_lookup_vuln(self, p: dict[str, Any]) -> dict[str, Any]:
        cve_id = str(p.get("cve_id", "")).strip().upper()
        if cve_id:
            return {"cve_id": cve_id, "found": cve_id in CVE_CATALOG, "data": CVE_CATALOG.get(cve_id)}
        return {"catalog": CVE_CATALOG}

    def _tool_lookup_mitre(self, p: dict[str, Any]) -> dict[str, Any]:
        tid = str(p.get("technique_id", "")).strip().upper()
        if tid:
            return {"technique_id": tid, "found": tid in MITRE_TECHNIQUES, "data": MITRE_TECHNIQUES.get(tid)}
        return {"techniques": MITRE_TECHNIQUES}

    def _tool_analyze_phishing(self, p: dict[str, Any]) -> dict[str, Any]:
        sub = PhishingSubmission(
            sender=str(p.get("sender", "")),
            reply_to=str(p.get("reply_to", "")),
            recipient=str(p.get("recipient", "")),
            subject=str(p.get("subject", "")),
            body=str(p.get("body", "")),
            spf_result=str(p.get("spf_result", "unknown")),
            dkim_result=str(p.get("dkim_result", "unknown")),
            dmarc_result=str(p.get("dmarc_result", "unknown")),
        )
        res = self._phishing_agent.run(sub)
        return {
            "is_phishing": res["is_phishing"],
            "phishing_score": res["phishing_score"],
            "signals": res["signals"],
            "domains": res["domains"],
        }

    def _tool_network_telemetry(self, p: dict[str, Any]) -> dict[str, Any]:
        host = str(p.get("host", "")).strip()
        events = self.repo.list_events(query=host, limit=150)
        connections = [
            {
                "event_id": e["event_id"],
                "source_ip": e["source_ip"],
                "dest_ip": e["dest_ip"] or e["host"],
                "host": e["host"],
                "action": e["action"],
                "severity": e["severity"],
            }
            for e in events
            if e["source_ip"] and e["source_ip"] != "0.0.0.0"
        ]
        suspicious = sum(1 for c in connections if c["severity"] in {"CRITICAL", "HIGH", "MEDIUM"})
        return {"connections": connections, "suspicious_links": suspicious}

    def _tool_generate_summary(self, p: dict[str, Any]) -> dict[str, Any]:
        metrics = self.repo.get_metrics()
        events = self.repo.list_events(limit=500)
        return {
            "report_type": str(p.get("report_type", "executive")),
            "metrics": metrics,
            "total_events": len(events),
        }
