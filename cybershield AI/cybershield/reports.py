"""Structured Security Analytics & Compliance Report Generator."""

from __future__ import annotations

from typing import Any

from .knowledge_base import ASSET_INVENTORY, CVE_CATALOG
from .models import utc_now_iso
from .storage import IncidentRepository


REPORT_TYPES: list[dict[str, str]] = [
    {"id": "executive", "name": "Executive Security Report", "description": "High-level SOC posture, critical incidents, and risk trend summary."},
    {"id": "incident", "name": "Incident Investigation Report", "description": "Detailed findings, MITRE mappings, evidence, and containment actions."},
    {"id": "threat_activity", "name": "Threat Activity & IOC Report", "description": "Correlated threat-intel indicators, source categories, and event velocity."},
    {"id": "vulnerability", "name": "Vulnerability & Posture Report", "description": "Detected CVEs, CVSS scores, missing patches, weak configs, and remediation status."},
    {"id": "phishing", "name": "Phishing Analysis Report", "description": "Email authentication failures, lookalike domains, and social engineering trends."},
    {"id": "agent_performance", "name": "AI Agent Performance Report", "description": "Agent execution durations, confidence, trace reliability, and tool telemetry."},
    {"id": "posture", "name": "Security Posture Assessment", "description": "Asset inventory criticality exposure and HITL governance readiness."},
    {"id": "audit", "name": "Audit & Compliance Report", "description": "Immutable analyst approvals, rejections, escalations, and system actions."},
]


def _filter_incidents(
    incidents: list[dict[str, Any]],
    *,
    severity: str = "",
    date_from: str = "",
    date_to: str = "",
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    sev_norm = severity.strip().upper()
    for inc in incidents:
        if sev_norm and sev_norm != "ALL" and inc.get("severity", "").upper() != sev_norm:
            continue
        created = inc.get("created_at", "")[:10]
        if date_from and created and created < date_from:
            continue
        if date_to and created and created > date_to:
            continue
        out.append(inc)
    return out


def generate_report(
    repo: IncidentRepository,
    *,
    report_type: str = "executive",
    severity: str = "ALL",
    date_from: str = "",
    date_to: str = "",
    incident_id: str = "",
) -> dict[str, Any]:
    """Generate a structured, evidence-grounded security report with Markdown export."""
    all_incidents = repo.list_incidents()
    incidents = _filter_incidents(
        all_incidents, severity=severity, date_from=date_from, date_to=date_to
    )
    if incident_id:
        incidents = [i for i in incidents if i.get("incident_id") == incident_id]

    events = repo.list_events(limit=500)
    traces = repo.list_execution_traces(limit=300)
    audit_logs = repo.list_audit_logs(limit=200)
    vuln_statuses = repo.get_vulnerability_statuses()
    investigations = repo.list_investigations(limit=100)
    generated_at = utc_now_iso()

    sim_count = sum(1 for i in incidents if i.get("is_simulated"))
    live_count = len(incidents) - sim_count
    pending_actions = sum(
        1
        for i in incidents
        for a in i.get("recommended_actions", [])
        if a.get("status") in {"PENDING", "REVIEW_REQUESTED"}
    )
    avg_risk = round(
        sum(int(i.get("risk_score", 0)) for i in incidents) / len(incidents), 1
    ) if incidents else 0.0

    # Distinguish Observed Facts, Analyst Conclusions, AI Interpretations, and Simulated Data
    observed_facts = [
        f"Total persisted incidents matching filter: {len(incidents)} ({sim_count} explicitly simulated, {live_count} ingested).",
        f"Total telemetry events recorded in repository: {len(events)}.",
        f"Pending human-in-the-loop containment actions: {pending_actions}.",
        f"Immutable audit records in scope: {len(audit_logs)}.",
    ]
    analyst_conclusions = [
        f"Incidents with human operator containment/monitoring updates: "
        f"{sum(1 for i in incidents if i.get('status') in {'CONTAINED', 'MONITORING', 'CLOSED'})}.",
        f"Verified vulnerability remediations recorded: "
        f"{sum(1 for v in vuln_statuses.values() if v.get('status') == 'VERIFIED_REMEDIATED')}.",
    ]
    ai_interpretations = [
        f"Average AI-computed risk score across matching incidents: {avg_risk}/100.",
        f"Autonomous investigations completed/awaiting review: {len(investigations)}.",
    ]
    data_provenance = (
        "Simulated demonstration scenarios are explicitly tagged (`is_simulated: true`); "
        "threat-intel and CVE mappings come from the built-in local knowledge base unless external feeds are configured."
    )

    rt = report_type.strip().lower()
    title_map = {r["id"]: r["name"] for r in REPORT_TYPES}
    report_title = title_map.get(rt, "Executive Security Report")

    sections: list[dict[str, Any]] = []

    if rt in {"executive", "posture"}:
        sections.append(
            {
                "heading": "Severity & Risk Summary",
                "items": [
                    f"{sev}: {sum(1 for i in incidents if i.get('severity') == sev)} incident(s)"
                    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
                ],
            }
        )
        sections.append(
            {
                "heading": "Monitored Asset Posture",
                "items": [
                    f"{asset} [{meta['criticality']}] ({meta['role']}, {meta['os']}) — "
                    f"{len(meta.get('missing_patches', []))} missing patch(es), "
                    f"{len(meta.get('weak_configs', []))} weak config(s)"
                    for asset, meta in ASSET_INVENTORY.items()
                ],
            }
        )
    elif rt == "incident":
        for inc in incidents[:10]:
            sections.append(
                {
                    "heading": f"{inc['incident_id']} — {inc['title']}",
                    "items": [
                        f"Severity: {inc['severity']} ({inc['risk_score']}/100) | Status: {inc['status']} | Assigned: {inc.get('assigned_analyst', 'Unassigned')}",
                        f"AI Interpretation: {inc['executive_summary']}",
                        f"Affected Assets: {', '.join(inc.get('affected_assets', [])) or 'N/A'}",
                        f"MITRE Mappings (heuristic/evidence-linked): {', '.join(m['technique_id'] + ' ' + m['technique_name'] for m in inc.get('mitre_mappings', [])) or 'None'}",
                    ],
                }
            )
    elif rt == "threat_activity":
        ioc_rows = sorted({ioc for inc in incidents for ioc in inc.get("iocs", [])})
        sections.append(
            {
                "heading": "Observed Indicators of Compromise (IOCs)",
                "items": ioc_rows or ["No malicious IOCs matched in selected scope."],
            }
        )
    elif rt == "vulnerability":
        sections.append(
            {
                "heading": "CVE Catalog & Asset Exposure Tracking",
                "items": [
                    f"{cve} (CVSS {meta['cvss']}) — {meta['title']} | Remediation: {meta['remediation']}"
                    for cve, meta in CVE_CATALOG.items()
                ],
            }
        )
    elif rt == "phishing":
        phish_incs = [i for i in incidents if "phishing" in i.get("category", "").lower()]
        sections.append(
            {
                "heading": "Phishing & Social Engineering Incidents",
                "items": [
                    f"{i['incident_id']} ({i['severity']}): {i['title']}"
                    for i in phish_incs
                ]
                or ["No phishing incidents matched the filter."],
            }
        )
    elif rt == "agent_performance":
        by_agent: dict[str, list[int]] = {}
        for tr in traces:
            by_agent.setdefault(tr["agent_name"], []).append(int(tr["duration_ms"]))
        sections.append(
            {
                "heading": "Specialized AI Agent Execution Telemetry",
                "items": [
                    f"{ag}: {len(durs)} execution(s), avg latency {round(sum(durs) / len(durs), 1)} ms"
                    for ag, durs in by_agent.items()
                ]
                or ["No agent execution traces recorded yet."],
            }
        )
    elif rt == "audit":
        sections.append(
            {
                "heading": "Recent Governance & Audit Events",
                "items": [
                    f"[{a['timestamp']}] {a['decision']} by {a['actor']} on {a['incident_id']} — {a.get('note', '')}"
                    for a in audit_logs[:25]
                ],
            }
        )

    md_lines = [
        f"# CYBERSHIELD AI — {report_title}",
        f"- **Generated At**: {generated_at}",
        f"- **Filters**: Severity={severity or 'ALL'}, DateFrom={date_from or 'Any'}, DateTo={date_to or 'Any'}",
        f"- **Data Provenance Notice**: {data_provenance}",
        "",
        "## 1. Observed Facts (Telemetry & Database Records)",
        *[f"- {x}" for x in observed_facts],
        "",
        "## 2. Analyst Conclusions & Verification",
        *[f"- {x}" for x in analyst_conclusions],
        "",
        "## 3. AI Interpretations (Requires Analyst Verification)",
        *[f"- {x}" for x in ai_interpretations],
        "",
    ]
    for sec in sections:
        md_lines.append(f"## {sec['heading']}")
        for item in sec["items"]:
            md_lines.append(f"- {item}")
        md_lines.append("")

    return {
        "report_id": f"RPT-{generated_at.replace(':', '').replace('-', '')[:15]}",
        "report_type": rt,
        "title": report_title,
        "generated_at": generated_at,
        "filters": {"severity": severity, "date_from": date_from, "date_to": date_to, "incident_id": incident_id},
        "data_provenance": data_provenance,
        "observed_facts": observed_facts,
        "analyst_conclusions": analyst_conclusions,
        "ai_interpretations": ai_interpretations,
        "sections": sections,
        "source_references": [i["incident_id"] for i in incidents[:20]],
        "markdown": "\n".join(md_lines),
    }
