"""Incident Investigation & Human-Approved Response Agent."""

from __future__ import annotations

import time
from typing import Any

from ..knowledge_base import THREAT_INTEL_DOMAINS, THREAT_INTEL_IPS
from ..llm_client import GeminiReasoningClient
from ..models import (
    AgentStepTrace,
    MitreMapping,
    RecommendedAction,
    SecurityEvent,
    Severity,
    VulnerabilityFinding,
    utc_now_iso,
)


class IncidentResponseAgent:
    """Synthesizes investigation timeline, explainable summary, and HITL defensive actions."""

    name = "IncidentResponseAgent"

    def __init__(self, llm_client: GeminiReasoningClient | None = None) -> None:
        self.llm = llm_client or GeminiReasoningClient()

    def run(
        self,
        *,
        title: str,
        category: str,
        severity: Severity,
        risk_score: int,
        events: list[SecurityEvent],
        iocs: list[str],
        affected_assets: list[str],
        affected_users: list[str],
        mitre_mappings: list[MitreMapping],
        vulnerabilities: list[VulnerabilityFinding],
        all_signals: list[str],
        is_phishing: bool,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        started_at = utc_now_iso()

        actions = self._plan_defensive_actions(
            severity=severity,
            iocs=iocs,
            affected_assets=affected_assets,
            affected_users=affected_users,
            mitre_mappings=mitre_mappings,
            vulnerabilities=vulnerabilities,
            is_phishing=is_phishing,
        )

        timeline = [
            {
                "timestamp": ev.timestamp,
                "source": ev.source.upper(),
                "host": ev.host,
                "actor": ev.user,
                "summary": f"{ev.action or 'EVENT'} ({ev.status}): {ev.details}",
            }
            for ev in events
        ]

        mitre_ids = [f"{m.technique_id} {m.technique_name}" for m in mitre_mappings]
        action_descs = [f"{a.action_type} -> {a.target}" for a in actions]

        executive_summary, llm_mode = self.llm.generate_incident_narrative(
            title=title,
            category=category,
            severity=severity,
            risk_score=risk_score,
            signals=all_signals,
            mitre_ids=mitre_ids,
            affected_assets=affected_assets,
            affected_users=affected_users,
            proposed_actions=action_descs,
        )

        explainability_notes = [
            f"Correlated {len(events)} telemetry event(s) across {len(affected_assets) or 1} asset(s).",
            f"Risk score {risk_score}/100 driven by {len(mitre_mappings)} MITRE ATT&CK mapping(s) and {len(iocs)} IOC match(es).",
            (
                "Sensitive containment actions require explicit human operator approval before execution."
                if any(a.requires_human_approval for a in actions)
                else "Low-risk informational event: no disruptive containment required."
            ),
        ]

        pending_count = sum(1 for a in actions if a.status == "PENDING")
        summary = (
            f"Compiled investigation narrative ({llm_mode}) and staged {len(actions)} defensive action(s) "
            f"({pending_count} awaiting human approval)."
        )

        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        trace = AgentStepTrace(
            agent_name=self.name,
            started_at=started_at,
            completed_at=utc_now_iso(),
            duration_ms=duration_ms,
            status="AWAITING_APPROVAL" if pending_count > 0 else "COMPLETE",
            summary=summary,
            signals_detected=[f"{a.action_type} ({a.status})" for a in actions],
            confidence=0.95 if actions else 0.85,
            reasoning="Synthesized cross-agent evidence into a least-disruptive containment playbook with HITL guardrails.",
        )

        return {
            "trace": trace,
            "executive_summary": executive_summary,
            "llm_mode": llm_mode,
            "explainability_notes": explainability_notes,
            "timeline": timeline,
            "recommended_actions": actions,
        }

    def _plan_defensive_actions(
        self,
        *,
        severity: Severity,
        iocs: list[str],
        affected_assets: list[str],
        affected_users: list[str],
        mitre_mappings: list[MitreMapping],
        vulnerabilities: list[VulnerabilityFinding],
        is_phishing: bool,
    ) -> list[RecommendedAction]:
        actions: list[RecommendedAction] = []

        if severity == "LOW" and not iocs and not is_phishing:
            actions.append(
                RecommendedAction(
                    action_type="LOG_BASELINE",
                    target=affected_assets[0] if affected_assets else "telemetry-stream",
                    description="Archive authorized maintenance activity to audit log; no containment needed.",
                    risk_impact="LOW",
                    requires_human_approval=False,
                    status="AUTO_EXECUTED",
                    decided_by="CyberShield Policy Engine",
                    decided_at=utc_now_iso(),
                    decision_note="Low-severity baseline event auto-cleared.",
                )
            )
            return actions

        # Block malicious IPs
        for ioc in iocs:
            if ioc.startswith("IP:"):
                ip = ioc.split(":", 1)[1]
                if ip in THREAT_INTEL_IPS:
                    actions.append(
                        RecommendedAction(
                            action_type="BLOCK_IP",
                            target=ip,
                            description=f"Block perimeter & firewall ingress/egress for malicious IP {ip}.",
                            risk_impact="MEDIUM",
                            requires_human_approval=True,
                            status="PENDING",
                        )
                    )
            elif ioc.startswith("DOMAIN:"):
                dom = ioc.split(":", 1)[1]
                if dom in THREAT_INTEL_DOMAINS:
                    actions.append(
                        RecommendedAction(
                            action_type="BLOCK_DOMAIN",
                            target=dom,
                            description=f"Sinkhole DNS & block web proxy access to malicious domain {dom}.",
                            risk_impact="MEDIUM",
                            requires_human_approval=True,
                            status="PENDING",
                        )
                    )

        # Revoke compromised sessions / users
        tech_ids = {m.technique_id for m in mitre_mappings}
        if ("T1078" in tech_ids or is_phishing) and affected_users:
            user = affected_users[0]
            actions.append(
                RecommendedAction(
                    action_type="REVOKE_SESSION",
                    target=user,
                    description=f"Revoke active SSO tokens & force MFA re-authentication for '{user}'.",
                    risk_impact="MEDIUM",
                    requires_human_approval=True,
                    status="PENDING",
                )
            )

        # Quarantine host on execution / lateral movement / ransomware precursor
        if ({"T1059.001", "T1021", "T1486", "T1041"} & tech_ids) and affected_assets:
            host = affected_assets[0]
            actions.append(
                RecommendedAction(
                    action_type="QUARANTINE_HOST",
                    target=host,
                    description=f"Isolate endpoint '{host}' via EDR network containment while preserving forensic memory.",
                    risk_impact="HIGH",
                    requires_human_approval=True,
                    status="PENDING",
                )
            )

        # Patch advisory for CVEs
        for vuln in vulnerabilities:
            actions.append(
                RecommendedAction(
                    action_type="PATCH_ADVISORY",
                    target=f"{vuln.affected_asset} ({vuln.cve_id})",
                    description=vuln.remediation,
                    risk_impact="LOW",
                    requires_human_approval=True,
                    status="PENDING",
                )
            )

        if not actions:
            actions.append(
                RecommendedAction(
                    action_type="NOTIFY_ADMIN",
                    target=affected_assets[0] if affected_assets else "soc-team",
                    description="Escalate alert summary to on-call IT/Security administrator for triage.",
                    risk_impact="LOW",
                    requires_human_approval=True,
                    status="PENDING",
                )
            )

        return actions
