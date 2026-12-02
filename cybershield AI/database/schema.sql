-- CYBERSHIELD AI PostgreSQL & SQLite Compatible Schema
-- Compatible with Grafana PostgreSQL datasource for real-time SOC observability.

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
    risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    status TEXT NOT NULL,
    executive_summary TEXT NOT NULL DEFAULT '',
    assigned_analyst TEXT NOT NULL DEFAULT 'Unassigned',
    investigation_id TEXT NOT NULL DEFAULT '',
    is_simulated BOOLEAN NOT NULL DEFAULT FALSE,
    payload_json JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS recommended_actions (
    action_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    action_type TEXT NOT NULL,
    target TEXT NOT NULL,
    risk_impact TEXT NOT NULL,
    requires_human_approval BOOLEAN NOT NULL DEFAULT TRUE,
    status TEXT NOT NULL,
    decided_by TEXT,
    decided_at TIMESTAMPTZ,
    decision_note TEXT
);

CREATE TABLE IF NOT EXISTS security_events (
    event_id TEXT PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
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
    is_simulated BOOLEAN NOT NULL DEFAULT FALSE,
    analyst_notes_json JSONB NOT NULL DEFAULT '[]',
    payload_json JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS investigations (
    investigation_id TEXT PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    incident_id TEXT NOT NULL DEFAULT '',
    trigger_event_id TEXT NOT NULL DEFAULT '',
    objective TEXT NOT NULL,
    status TEXT NOT NULL,
    checkpoint_step TEXT NOT NULL DEFAULT '',
    confidence REAL NOT NULL DEFAULT 0.0,
    payload_json JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_memory (
    memory_id TEXT PRIMARY KEY,
    category TEXT NOT NULL CHECK (category IN ('WORKING', 'EPISODIC', 'KNOWLEDGE')),
    investigation_id TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    tags_json JSONB NOT NULL DEFAULT '[]',
    access_role TEXT NOT NULL DEFAULT 'ANALYST',
    retention_days INTEGER NOT NULL DEFAULT 30,
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agent_messages (
    message_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    message_type TEXT NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    task_ref TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'DELIVERED',
    summary TEXT NOT NULL,
    evidence_refs_json JSONB NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS execution_traces (
    trace_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL DEFAULT '',
    incident_id TEXT NOT NULL DEFAULT '',
    agent_name TEXT NOT NULL,
    task_name TEXT NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ NOT NULL,
    duration_ms INTEGER NOT NULL,
    status TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT 'hybrid-local',
    retries INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    tool_calls_json JSONB NOT NULL DEFAULT '[]',
    payload_json JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    notification_id TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    incident_id TEXT NOT NULL DEFAULT '',
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS vulnerability_status (
    finding_key TEXT PRIMARY KEY,
    cve_or_finding TEXT NOT NULL,
    asset TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    updated_by TEXT NOT NULL DEFAULT 'System',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    note TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS tool_executions (
    execution_id TEXT PRIMARY KEY,
    tool_name TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    status TEXT NOT NULL,
    duration_ms INTEGER NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    summary TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS copilot_messages (
    msg_id TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    metadata_json JSONB NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS app_settings (
    setting_key TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
    audit_id TEXT PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    incident_id TEXT NOT NULL,
    action_id TEXT,
    actor TEXT NOT NULL,
    decision TEXT NOT NULL,
    note TEXT
);

CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);
CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON incidents(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_actions_status ON recommended_actions(status);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON security_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_investigations_created ON investigations(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_memory_category ON agent_memory(category, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_unread ON notifications(is_read, created_at DESC);
