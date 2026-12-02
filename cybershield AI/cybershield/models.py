"""Typed domain models for CYBERSHIELD AI multi-agent pipeline."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal
import uuid


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(prefix: str) -> str:
    """Generate a short prefixed unique identifier."""
    return f"{prefix}-{uuid.uuid4().hex[:8].upper()}"


Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
ApprovalStatus = Literal["PENDING", "APPROVED", "REJECTED", "REVIEW_REQUESTED", "AUTO_EXECUTED"]
IncidentStatus = Literal[
    "ANALYZING",
    "AWAITING_APPROVAL",
    "CONTAINED",
    "MONITORING",
    "CLOSED",
]
AgentRunStatus = Literal["Idle", "Running", "Waiting", "Completed", "Failed", "Disabled"]
MemoryCategory = Literal["WORKING", "EPISODIC", "KNOWLEDGE"]
RoleName = Literal["ADMIN", "ANALYST", "VIEWER"]


@dataclass
class SecurityEvent:
    """Normalized telemetry event ingested from logs or sensors."""

    event_id: str = field(default_factory=lambda: new_id("EVT"))
    timestamp: str = field(default_factory=utc_now_iso)
    source: str = "auth"  # auth | edr | firewall | dns | cloud_iam | email
    host: str = "unknown-host"
    user: str = "unknown"
    source_ip: str = "0.0.0.0"
    dest_ip: str = ""
    action: str = ""
    status: str = ""
    details: str = ""
    file_hash: str = ""
    cve_ids: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PhishingSubmission:
    """Email or suspicious message submitted for phishing analysis."""

    submission_id: str = field(default_factory=lambda: new_id("PHISH"))
    sender: str = ""
    reply_to: str = ""
    recipient: str = ""
    subject: str = ""
    body: str = ""
    urls: list[str] = field(default_factory=list)
    attachments: list[str] = field(default_factory=list)
    spf_result: str = "unknown"  # pass | fail | softfail | none | unknown
    dkim_result: str = "unknown"
    dmarc_result: str = "unknown"
    reported_by_user: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AgentStepTrace:
    """Trace record emitted by each agent during orchestration."""

    agent_name: str
    started_at: str
    completed_at: str
    duration_ms: int
    status: str
    summary: str
    signals_detected: list[str] = field(default_factory=list)
    confidence: float = 0.0
    reasoning: str = ""
    trace_id: str = field(default_factory=lambda: new_id("TRC"))
    tool_calls: list[str] = field(default_factory=list)
    retries: int = 0
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class MitreMapping:
    """Mapped MITRE ATT&CK technique."""

    technique_id: str
    technique_name: str
    tactic: str
    confidence: float
    evidence: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VulnerabilityFinding:
    """Assessed vulnerability or exposure tied to the incident."""

    cve_id: str
    title: str
    cvss_score: float
    affected_asset: str
    actively_exploited: bool
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RecommendedAction:
    """Defensive response action proposed by the Incident Response Agent."""

    action_id: str = field(default_factory=lambda: new_id("ACT"))
    action_type: str = "NOTIFY_ADMIN"  # BLOCK_IP | QUARANTINE_HOST | REVOKE_SESSION | DISABLE_USER | BLOCK_DOMAIN | PATCH_ADVISORY | NOTIFY_ADMIN
    target: str = ""
    description: str = ""
    risk_impact: str = "LOW"  # LOW | MEDIUM | HIGH
    requires_human_approval: bool = True
    status: ApprovalStatus = "PENDING"
    decided_by: str | None = None
    decided_at: str | None = None
    decision_note: str | None = None
    requesting_agent: str = "IncidentResponseAgent"
    evidence_refs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ThreatIntelEnrichment:
    """Enriched IOC context (IP geolocation, domain reputation, file hash malware family)."""

    ioc_type: str  # IP | DOMAIN | HASH
    value: str
    reputation: str
    confidence: float
    attribution: str
    geolocation: str = ""
    asn: str = ""
    tags: list[str] = field(default_factory=list)
    source: str = "CyberShield Built-in Threat Knowledge Base (Simulated/Static)"
    verified: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ConfigExposureFinding:
    """Missing patch, weak configuration, or exposed service detected on an asset."""

    asset: str
    finding_type: str  # MISSING_PATCH | WEAK_CONFIG | EXPOSED_SERVICE
    severity: Severity
    detail: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TriageSummary:
    """AI alert triage & false-positive reduction metrics for an incident."""

    raw_events_count: int
    alerts_detected: int
    false_positives_filtered: int
    grouped_into_incident: bool
    classification: Severity
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AgentMessage:
    """Structured agent-to-agent collaboration message."""

    message_id: str = field(default_factory=lambda: new_id("MSG"))
    investigation_id: str = ""
    sender: str = ""
    recipient: str = ""
    message_type: str = "EVIDENCE_HANDOFF"  # TASK_ASSIGNED | EVIDENCE_HANDOFF | CONFLICT_FLAG | REVIEW_REQUEST | RESULT_PUBLISHED
    timestamp: str = field(default_factory=utc_now_iso)
    task_ref: str = ""
    status: str = "DELIVERED"
    summary: str = ""
    evidence_refs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class InvestigationRecord:
    """Autonomous multi-agent investigation lifecycle record."""

    investigation_id: str = field(default_factory=lambda: new_id("INV"))
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)
    trigger_event_id: str = ""
    incident_id: str = ""
    objective: str = ""
    status: str = "COMPLETED"  # QUEUED | RUNNING | AWAITING_APPROVAL | COMPLETED | CANCELLED | FAILED
    checkpoint_step: str = "incident_response"
    agents_involved: list[str] = field(default_factory=list)
    task_history: list[dict[str, Any]] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)
    unresolved_questions: list[str] = field(default_factory=list)
    confidence: float = 0.0
    risk_assessment: dict[str, Any] = field(default_factory=dict)
    recommended_actions: list[dict[str, Any]] = field(default_factory=list)
    analyst_decision: str = "PENDING_REVIEW"
    is_simulated: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class MemoryEntry:
    """Structured memory entry (Working, Episodic, Knowledge)."""

    memory_id: str = field(default_factory=lambda: new_id("MEM"))
    category: MemoryCategory = "WORKING"
    investigation_id: str = ""
    source: str = ""
    title: str = ""
    content: str = ""
    tags: list[str] = field(default_factory=list)
    access_role: RoleName = "ANALYST"
    retention_days: int = 30
    verified: bool = False
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class NotificationItem:
    """Platform notification item for SOC operators."""

    notification_id: str = field(default_factory=lambda: new_id("NTF"))
    category: str = "INCIDENT"  # INCIDENT | APPROVAL | AGENT | VULNERABILITY | REPORT
    severity: Severity = "INFO"
    title: str = ""
    message: str = ""
    incident_id: str = ""
    read: bool = False
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class IncidentRecord:
    """Full correlated incident produced by the CyberShield orchestrator."""

    incident_id: str = field(default_factory=lambda: new_id("INC"))
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)
    title: str = ""
    category: str = "Multi-Stage Threat"
    severity: Severity = "MEDIUM"
    risk_score: int = 50  # 0-100
    status: IncidentStatus = "ANALYZING"
    executive_summary: str = ""
    explainability_notes: list[str] = field(default_factory=list)
    affected_assets: list[str] = field(default_factory=list)
    affected_users: list[str] = field(default_factory=list)
    iocs: list[str] = field(default_factory=list)
    threat_intel_enrichments: list[ThreatIntelEnrichment] = field(default_factory=list)
    mitre_mappings: list[MitreMapping] = field(default_factory=list)
    vulnerabilities: list[VulnerabilityFinding] = field(default_factory=list)
    config_exposures: list[ConfigExposureFinding] = field(default_factory=list)
    triage_summary: TriageSummary | None = None
    timeline: list[dict[str, str]] = field(default_factory=list)
    recommended_actions: list[RecommendedAction] = field(default_factory=list)
    agent_traces: list[AgentStepTrace] = field(default_factory=list)
    raw_events: list[dict[str, Any]] = field(default_factory=list)
    llm_mode: str = "hybrid-local"
    assigned_analyst: str = "Unassigned"
    analyst_notes: list[dict[str, str]] = field(default_factory=list)
    investigation_id: str = ""
    is_simulated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
