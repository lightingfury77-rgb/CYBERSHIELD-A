"""Comprehensive tests for CYBERSHIELD AI agents, orchestrator, storage, and API."""

from __future__ import annotations

import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from cybershield.api_server import CyberShieldService, create_http_server
from cybershield.models import PhishingSubmission, SecurityEvent
from cybershield.orchestrator import CyberShieldOrchestrator
from cybershield.simulator import build_scenario
from cybershield.storage import IncidentRepository


class TestCyberShieldAgentsAndOrchestrator(unittest.TestCase):
    def setUp(self) -> None:
        self.orchestrator = CyberShieldOrchestrator()

    def test_phishing_to_lateral_movement_scenario(self) -> None:
        events, phishing, title = build_scenario("phishing_to_lateral_movement")
        inc = self.orchestrator.investigate(
            events=events,
            phishing_submission=phishing,
            title_hint=title,
        )
        self.assertEqual(inc.severity, "CRITICAL")
        self.assertGreaterEqual(inc.risk_score, 80)
        self.assertEqual(inc.status, "AWAITING_APPROVAL")
        self.assertEqual(len(inc.agent_traces), 5)

        mitre_ids = {m.technique_id for m in inc.mitre_mappings}
        self.assertIn("T1566.002", mitre_ids)
        self.assertIn("T1059.001", mitre_ids)
        self.assertIn("T1021", mitre_ids)

        action_types = {a.action_type for a in inc.recommended_actions}
        self.assertIn("BLOCK_IP", action_types)
        self.assertIn("REVOKE_SESSION", action_types)
        self.assertIn("QUARANTINE_HOST", action_types)

    def test_ssh_brute_force_with_cve(self) -> None:
        events, phishing, title = build_scenario("ssh_brute_force_cve")
        inc = self.orchestrator.investigate(
            events=events,
            phishing_submission=phishing,
            title_hint=title,
        )
        self.assertIn(inc.severity, {"HIGH", "CRITICAL"})
        self.assertTrue(any(v.cve_id == "CVE-2024-6387" for v in inc.vulnerabilities))
        self.assertTrue(any(m.technique_id == "T1110" for m in inc.mitre_mappings))
        self.assertTrue(any(a.action_type == "PATCH_ADVISORY" for a in inc.recommended_actions))

    def test_ransomware_precursor_exfil(self) -> None:
        events, phishing, title = build_scenario("ransomware_precursor_exfil")
        inc = self.orchestrator.investigate(
            events=events,
            phishing_submission=phishing,
            title_hint=title,
        )
        self.assertEqual(inc.severity, "CRITICAL")
        mitre_ids = {m.technique_id for m in inc.mitre_mappings}
        self.assertIn("T1041", mitre_ids)
        self.assertIn("T1548", mitre_ids)
        self.assertIn("IP:45.155.205.91", inc.iocs)
        # Verify GeoIP + Hash Threat Intel Enrichment
        self.assertTrue(any(e.ioc_type == "IP" and e.geolocation for e in inc.threat_intel_enrichments))
        self.assertTrue(any(e.ioc_type == "HASH" and "LockBit" in e.attribution for e in inc.threat_intel_enrichments))
        # Verify Config/Patch/Service Vulnerability Assessment
        self.assertTrue(any(c.finding_type == "MISSING_PATCH" for c in inc.config_exposures))
        self.assertTrue(any(c.finding_type == "WEAK_CONFIG" for c in inc.config_exposures))
        # Verify AI Alert Triage Summary
        self.assertIsNotNone(inc.triage_summary)
        self.assertTrue(inc.triage_summary.grouped_into_incident)

    def test_benign_baseline_low_risk_auto_cleared(self) -> None:
        events, phishing, title = build_scenario("benign_admin_activity")
        inc = self.orchestrator.investigate(
            events=events,
            phishing_submission=phishing,
            title_hint=title,
        )
        self.assertEqual(inc.severity, "LOW")
        self.assertLess(inc.risk_score, 35)
        self.assertEqual(inc.status, "CLOSED")
        self.assertEqual(inc.recommended_actions[0].status, "AUTO_EXECUTED")

    def test_standalone_phishing_lookalike_detection(self) -> None:
        sub = PhishingSubmission(
            sender="admin@paypa1-security-alert.net",
            reply_to="drop@evil.xyz",
            recipient="user@org.local",
            subject="URGENT: Password Expired",
            body="Verify your password immediately at https://paypa1-security-alert.net/auth",
            spf_result="fail",
            dmarc_result="fail",
        )
        inc = self.orchestrator.investigate(events=[], phishing_submission=sub)
        self.assertIn(inc.severity, {"HIGH", "CRITICAL"})
        self.assertIn("DOMAIN:paypa1-security-alert.net", inc.iocs)


class TestRepositoryAndHTTPAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        db_path = Path(self.tmp_dir.name) / "test_cybershield.db"
        self.repo = IncidentRepository(db_path=db_path)
        self.service = CyberShieldService(repo=self.repo)
        self.server = create_http_server(service=self.service, host="127.0.0.1", port=0)

    def tearDown(self) -> None:
        self.server.server_close()
        self.tmp_dir.cleanup()

    def _req(
        self,
        path: str,
        method: str = "GET",
        body: dict | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict | str]:
        client_sock, server_sock = socket.socketpair()
        payload = json.dumps(body).encode("utf-8") if body is not None else b""
        headers = [
            f"{method} {path} HTTP/1.1",
            "Host: localhost",
            "Connection: close",
        ]
        if extra_headers:
            for k, v in extra_headers.items():
                headers.append(f"{k}: {v}")
        if body is not None:
            headers.append("Content-Type: application/json")
            headers.append(f"Content-Length: {len(payload)}")
        raw_req = ("\r\n".join(headers) + "\r\n\r\n").encode("utf-8") + payload
        client_sock.sendall(raw_req)
        client_sock.shutdown(socket.SHUT_WR)

        # Invoke the actual HTTP RequestHandlerClass concurrently over socketpair
        def handle() -> None:
            try:
                self.server.RequestHandlerClass(server_sock, ("127.0.0.1", 0), self.server)
            finally:
                server_sock.close()

        t = threading.Thread(target=handle, daemon=True)
        t.start()

        chunks = []
        while True:
            chunk = client_sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
        client_sock.close()
        t.join(timeout=2)

        raw_resp = b"".join(chunks).decode("utf-8")
        head, _, resp_body = raw_resp.partition("\r\n\r\n")
        status_code = int(head.splitlines()[0].split()[1])
        if "application/json" in head:
            return status_code, json.loads(resp_body)
        return status_code, resp_body

    def test_end_to_end_api_and_human_approval_workflow(self) -> None:
        status, html = self._req("/")
        self.assertEqual(status, 200)
        self.assertIn("CYBERSHIELD AI", html)

        status, health = self._req("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(health["status"], "ok")

        # Simulate incident
        status, inc = self._req(
            "/api/simulate",
            method="POST",
            body={"scenario_id": "ssh_brute_force_cve"},
        )
        self.assertEqual(status, 201)
        inc_id = inc["incident_id"]
        self.assertEqual(inc["status"], "AWAITING_APPROVAL")

        # Approve/reject all pending actions via HITL endpoint
        pending = [a for a in inc["recommended_actions"] if a["status"] == "PENDING"]
        self.assertGreater(len(pending), 0)

        for idx, act in enumerate(pending):
            decision = "APPROVED" if idx == 0 else "REJECTED"
            status, updated = self._req(
                f"/api/incidents/{inc_id}/actions/{act['action_id']}/decision",
                method="POST",
                body={"decision": decision, "actor": "TestOperator"},
            )
            self.assertEqual(status, 200)

        self.assertEqual(updated["status"], "CONTAINED")

        # Verify metrics & audit log
        _, metrics = self._req("/api/metrics")
        self.assertEqual(metrics["total_incidents"], 1)
        self.assertEqual(metrics["pending_approvals"], 0)

        _, audit = self._req("/api/audit")
        self.assertGreaterEqual(len(audit["audit_logs"]), len(pending) + 1)

        # Verify custom log ingestion & phishing endpoint
        status, custom_inc = self._req(
            "/api/ingest/logs",
            method="POST",
            body={
                "title": "Custom Test Log",
                "events": [
                    SecurityEvent(
                        source="edr",
                        host="fin-db-01",
                        user="svc_app",
                        source_ip="45.155.205.91",
                        action="PRIV_ESC_ATTEMPT",
                        status="ALERT",
                        details="sudo /bin/bash executed",
                    ).to_dict()
                ],
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(custom_inc["title"], "Custom Test Log")

        status, phish_inc = self._req(
            "/api/analyze/phishing",
            method="POST",
            body={
                "sender": "alert@paypa1-security-alert.net",
                "recipient": "user@org.local",
                "subject": "URGENT: Verify Password",
                "body": "Click https://paypa1-security-alert.net/verify",
                "spf_result": "fail",
                "dmarc_result": "fail",
            },
        )
        self.assertEqual(status, 201)
        self.assertIn(phish_inc["severity"], {"HIGH", "CRITICAL"})

    def test_enterprise_endpoints_rbac_tools_copilot_and_security(self) -> None:
        # Static asset serving and path traversal block
        st_css, css = self._req("/assets/styles.css")
        self.assertEqual(st_css, 200)
        self.assertIn("#080d18", css)
        st_trav, _ = self._req("/assets/../run.py")
        self.assertEqual(st_trav, 404)

        # Seed via simulation
        st_sim, inc = self._req("/api/simulate", method="POST", body={"scenario_id": "phishing_to_lateral_movement"})
        self.assertEqual(st_sim, 201)
        inc_id = inc["incident_id"]

        # SOC Overview, Agents, Investigations, Memory, Collaboration, Observability, Evaluation
        st, soc = self._req("/api/soc/overview?days=30&severity=ALL")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(soc["kpis"]["total_security_events"], 1)

        st, ag = self._req("/api/agents/status")
        self.assertEqual(st, 200)
        self.assertEqual(len(ag["agents"]), 5)

        st, invs = self._req("/api/investigations")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(len(invs["investigations"]), 1)
        inv_id = invs["investigations"][0]["investigation_id"]

        st, mems = self._req("/api/memory")
        self.assertEqual(st, 200)
        cats = {m["category"] for m in mems["memories"]}
        self.assertTrue({"WORKING", "EPISODIC", "KNOWLEDGE"} <= cats)

        st, msgs = self._req(f"/api/collaboration/messages?investigation_id={inv_id}")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(len(msgs["messages"]), 4)

        st, traces = self._req("/api/observability/traces")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(len(traces["traces"]), 5)

        st, evm = self._req("/api/evaluation/metrics")
        self.assertEqual(st, 200)
        self.assertIn("task_success_rate_pct", evm)

        # Live Threat Monitor actions: list, note, assign, review, escalate
        st, ev_list = self._req("/api/events")
        self.assertEqual(st, 200)
        ev_id = ev_list["events"][0]["event_id"]

        st, updated_ev = self._req(f"/api/events/{ev_id}/note", method="POST", body={"note": "Checked firewall flow"})
        self.assertEqual(st, 200)
        self.assertEqual(len(updated_ev["analyst_notes"]), 1)

        st, _ = self._req(f"/api/events/{ev_id}/assign", method="POST", body={"assigned_to": "Lead-Responder"})
        self.assertEqual(st, 200)

        st, _ = self._req(f"/api/events/{ev_id}/review", method="POST", body={"status": "REVIEWED"})
        self.assertEqual(st, 200)

        # Tool Registry + RBAC denial check for VIEWER role
        st, denied = self._req(
            "/api/tools/analyze_phishing_payload/execute",
            method="POST",
            body={"params": {"sender": "a@b.com"}},
            extra_headers={"X-CyberShield-Role": "VIEWER"},
        )
        self.assertEqual(denied.get("error") is not None and st, 403)

        st, ip_res = self._req(
            "/api/tools/lookup_ip_reputation/execute",
            method="POST",
            body={"params": {"ip": "185.220.101.45"}},
        )
        self.assertEqual(st, 200)
        self.assertTrue(ip_res["result"]["matched"])

        # Copilot
        st, cop = self._req("/api/copilot/chat", method="POST", body={"question": "Investigate IP 185.220.101.45"})
        self.assertEqual(st, 200)
        self.assertIn("185.220.101.45", cop["content"])

        # Threat Intel, Network Digital Twin, Vulnerabilities, MITRE, Reports, Search, Notifications
        st, ti = self._req("/api/threat-intel/lookup", method="POST", body={"indicator": "paypa1-security-alert.net"})
        self.assertEqual(st, 200)
        self.assertEqual(ti["reputation"], "MALICIOUS")

        st, twin = self._req("/api/network/simulate-impact", method="POST", body={"asset_id": "ws-hr-14"})
        self.assertEqual(st, 200)
        self.assertTrue(twin["is_simulated"])

        # Verification note required for VERIFIED_REMEDIATED
        st, _ = self._req(
            "/api/vulnerabilities/status",
            method="POST",
            body={"finding_key": "CVE:CVE-2024-6387", "cve_or_finding": "CVE-2024-6387", "asset": "web-edge-02", "status": "VERIFIED_REMEDIATED", "note": ""},
        )
        self.assertEqual(st, 400)

        st, v_ok = self._req(
            "/api/vulnerabilities/status",
            method="POST",
            body={"finding_key": "CVE:CVE-2024-6387", "cve_or_finding": "CVE-2024-6387", "asset": "web-edge-02", "status": "VERIFIED_REMEDIATED", "note": "Upgraded OpenSSH to 9.8p1"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(v_ok["status"], "VERIFIED_REMEDIATED")

        st, mitre = self._req("/api/mitre")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(len(mitre["techniques"]), 10)

        st, rpt = self._req("/api/reports/generate", method="POST", body={"report_type": "executive", "severity": "ALL"})
        self.assertEqual(st, 201)
        self.assertIn("Observed Facts", rpt["markdown"])

        st, srch = self._req(f"/api/search?q={inc_id}")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(len(srch["results"]), 1)

        st, ntf = self._req("/api/notifications")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(len(ntf["notifications"]), 1)

        # Settings RBAC: ANALYST blocked (403), ADMIN allowed (200), secrets never leaked
        st, _ = self._req("/api/settings", method="POST", body={"log_level": "DEBUG"}, extra_headers={"X-CyberShield-Role": "ANALYST"})
        self.assertEqual(st, 403)
        st, set_ok = self._req("/api/settings", method="POST", body={"log_level": "DEBUG"}, extra_headers={"X-CyberShield-Role": "ADMIN"})
        self.assertEqual(st, 200)
        self.assertEqual(set_ok["runtime_settings"]["log_level"], "DEBUG")
        st, cfg = self._req("/api/settings")
        self.assertEqual(st, 200)
        self.assertNotIn("gemini_api_key", json.dumps(cfg))


if __name__ == "__main__":
    unittest.main()
