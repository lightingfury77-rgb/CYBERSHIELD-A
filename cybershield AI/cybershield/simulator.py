"""Safe realistic attack & telemetry scenario simulator for demos and validation."""

from __future__ import annotations

from typing import Any

from .models import PhishingSubmission, SecurityEvent


SCENARIOS: dict[str, dict[str, Any]] = {
    "phishing_to_lateral_movement": {
        "name": "Spearphishing -> Credential Compromise -> Lateral Movement",
        "description": (
            "An HR employee receives a lookalike Microsoft SSO phishing email, followed by "
            "anomalous login from an AiTM proxy IP, encoded PowerShell execution, and lateral SSH to prod-auth-01."
        ),
        "severity_hint": "CRITICAL",
    },
    "ssh_brute_force_cve": {
        "name": "External SSH Brute Force & OpenSSH CVE Probe",
        "description": (
            "Known Tor exit node launches rapid SSH brute-force attempts against web-edge-02 "
            "running vulnerable OpenSSH (CVE-2024-6387) and conducts port scanning."
        ),
        "severity_hint": "HIGH",
    },
    "ransomware_precursor_exfil": {
        "name": "Ransomware Precursor & C2 Data Exfiltration",
        "description": (
            "Endpoint detects encoded PowerShell, privilege escalation attempt, C2 DNS beaconing "
            "to malicious domain, and outbound data transfer to a drop server from fin-db-01."
        ),
        "severity_hint": "CRITICAL",
    },
    "benign_admin_activity": {
        "name": "Routine Authorized Admin Maintenance (Low-Noise Baseline)",
        "description": (
            "Normal authenticated admin SSH session from internal subnet with signed package update; "
            "verifies low false-positive handling."
        ),
        "severity_hint": "LOW",
    },
}


def build_scenario(scenario_id: str) -> tuple[list[SecurityEvent], PhishingSubmission | None, str]:
    """Return (events, optional_phishing_submission, scenario_title) for a safe test scenario."""
    if scenario_id == "phishing_to_lateral_movement":
        phishing = PhishingSubmission(
            sender="security-notice@micros0ft-sso-verify.com",
            reply_to="harvest-drop@micros0ft-sso-verify.com",
            recipient="elena.vance@org.local",
            subject="URGENT: Password Expired — Verify SSO Account Within 2 Hours",
            body=(
                "Dear User, your corporate Microsoft SSO session has been suspended due to unusual activity. "
                "Click immediately to verify your password and MFA token or your account will be locked: "
                "https://micros0ft-sso-verify.com/auth/login?id=8841"
            ),
            urls=["https://micros0ft-sso-verify.com/auth/login?id=8841"],
            attachments=["SSO_Reset_Instructions.html"],
            spf_result="fail",
            dkim_result="fail",
            dmarc_result="fail",
            reported_by_user=True,
        )
        events = [
            SecurityEvent(
                source="email",
                host="ws-hr-14",
                user="elena.vance",
                source_ip="198.51.100.66",
                action="LINK_CLICKED",
                status="ALERT",
                details="User clicked unverified external SSO link micros0ft-sso-verify.com",
            ),
            SecurityEvent(
                source="cloud_iam",
                host="prod-auth-01",
                user="elena.vance",
                source_ip="198.51.100.66",
                action="SSO_LOGIN",
                status="SUCCESS",
                details="Impossible travel login from AiTM PhishKit proxy node bypassing legacy session token",
            ),
            SecurityEvent(
                source="edr",
                host="ws-hr-14",
                user="elena.vance",
                source_ip="10.20.4.14",
                action="PROCESS_START",
                status="SUSPICIOUS",
                details="powershell.exe -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA... spawned by browser",
            ),
            SecurityEvent(
                source="auth",
                host="prod-auth-01",
                user="elena.vance",
                source_ip="10.20.4.14",
                dest_ip="10.10.1.5",
                action="SSH_LATERAL_LOGIN",
                status="SUCCESS",
                details="Unexpected lateral SSH access from HR workstation to Identity SSO server",
            ),
        ]
        return events, phishing, SCENARIOS[scenario_id]["name"]

    if scenario_id == "ssh_brute_force_cve":
        events = [
            SecurityEvent(
                source="firewall",
                host="web-edge-02",
                user="root",
                source_ip="185.220.101.45",
                dest_ip="10.10.2.20",
                action="PORT_SCAN",
                status="BLOCKED",
                details="Rapid port scan across TCP 22, 80, 443, 5432, 8080 from Tor exit node",
            ),
            SecurityEvent(
                source="auth",
                host="web-edge-02",
                user="admin",
                source_ip="185.220.101.45",
                action="SSH_FAILED_LOGIN",
                status="FAILURE",
                details="148 failed SSH password attempts in 90 seconds targeting root and admin",
                cve_ids=["CVE-2024-6387"],
                metadata={"failed_attempts": 148},
            ),
            SecurityEvent(
                source="auth",
                host="web-edge-02",
                user="deploy",
                source_ip="91.214.124.77",
                action="SSH_EXPLOIT_PROBE",
                status="ALERT",
                details="Pre-auth race condition probe matching OpenSSH CVE-2024-6387 signature",
                cve_ids=["CVE-2024-6387"],
            ),
        ]
        return events, None, SCENARIOS[scenario_id]["name"]

    if scenario_id == "ransomware_precursor_exfil":
        events = [
            SecurityEvent(
                source="edr",
                host="fin-db-01",
                user="svc_backup",
                source_ip="10.10.9.12",
                action="PRIV_ESC_ATTEMPT",
                status="ALERT",
                details="sudo /bin/bash privilege escalation and shadow copy enumeration detected",
                file_hash="4a44dc15364204a80fe80e9039455cc1608281820fe2b24f1e5233ade6af1dd5",
                cve_ids=["CVE-2024-21626"],
            ),
            SecurityEvent(
                source="dns",
                host="fin-db-01",
                user="svc_backup",
                source_ip="10.10.9.12",
                action="DNS_BEACON",
                status="SUSPICIOUS",
                details="Periodic DNS beacon every 30s to C2 domain cdn-telemetry-sync.top",
                metadata={"domain": "cdn-telemetry-sync.top"},
            ),
            SecurityEvent(
                source="firewall",
                host="fin-db-01",
                user="svc_backup",
                source_ip="45.155.205.91",
                dest_ip="203.0.113.42",
                action="OUTBOUND_TRANSFER",
                status="ALERT",
                details="Large encrypted 2.4 GB outbound transfer to known exfiltration drop server; mass file rename precursor",
                metadata={"bytes_transferred_mb": 2400},
            ),
        ]
        return events, None, SCENARIOS[scenario_id]["name"]

    # Default: benign_admin_activity
    events = [
        SecurityEvent(
            source="auth",
            host="dev-k8s-node-03",
            user="sre_alice",
            source_ip="10.0.1.25",
            action="SSH_LOGIN",
            status="SUCCESS",
            details="Scheduled maintenance login via hardware MFA key during approved change window",
        ),
        SecurityEvent(
            source="edr",
            host="dev-k8s-node-03",
            user="sre_alice",
            source_ip="10.0.1.25",
            action="PACKAGE_UPDATE",
            status="SUCCESS",
            details="apt-get upgrade verified signed packages",
        ),
    ]
    return events, None, SCENARIOS["benign_admin_activity"]["name"]
