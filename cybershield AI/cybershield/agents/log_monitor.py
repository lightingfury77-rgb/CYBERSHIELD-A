"""Log Monitor & Behavioral Anomaly Detection Agent."""

from __future__ import annotations

import re
import time
from typing import Any

from ..models import AgentStepTrace, SecurityEvent, utc_now_iso


class LogMonitorAgent:
    """Monitors security telemetry (auth, EDR, firewall, DNS, cloud IAM) for anomalies."""

    name = "LogMonitorAgent"

    PATTERNS: list[tuple[str, str, float]] = [
        (r"failed|brute|invalid password", "Brute-force authentication pattern detected", 0.78),
        (r"encodedcommand|-enc\b|powershell.*sqbf|iex\s*\(", "Obfuscated / encoded PowerShell execution", 0.92),
        (r"impossible travel|aitm|bypass", "Anomalous session / impossible travel login", 0.90),
        (r"lateral|ssh_lateral|psexec|wmic", "Suspicious lateral movement across hosts", 0.86),
        (r"port_scan|port scan|nmap", "Network service discovery / port scanning", 0.75),
        (r"priv_esc|sudo.*bash|shadow copy|vssadmin", "Privilege escalation or ransomware precursor", 0.94),
        (r"beacon|c2|exfil|outbound_transfer", "Suspicious C2 beaconing or outbound data exfiltration", 0.93),
        (r"exploit|race condition|cve-", "Active vulnerability exploit probe detected", 0.89),
        (r"policy_violation|mfa_disabled|public_acl|unencrypted|root_login", "Security policy violation detected", 0.83),
        (r"malware|trojan|ransomware|dropper|beacon", "Malware indicator detected on endpoint", 0.91),
    ]

    def run(self, events: list[SecurityEvent]) -> dict[str, Any]:
        t0 = time.perf_counter()
        started_at = utc_now_iso()

        signals: list[str] = []
        suspicious_events: list[dict[str, Any]] = []
        extracted_ips: set[str] = set()
        extracted_domains: set[str] = set()
        extracted_hashes: set[str] = set()
        affected_assets: set[str] = set()
        affected_users: set[str] = set()
        cves_seen: set[str] = set()
        sources_seen: set[str] = set()
        max_conf = 0.0

        # Optional Pandas statistical summary if installed
        df_summary = self._optional_pandas_summary(events)

        for ev in events:
            if ev.source:
                sources_seen.add(ev.source.lower())
            if ev.source_ip and ev.source_ip != "0.0.0.0":
                extracted_ips.add(ev.source_ip)
            if ev.dest_ip:
                extracted_ips.add(ev.dest_ip)
            if ev.host and ev.host != "unknown-host":
                affected_assets.add(ev.host)
            if ev.user and ev.user != "unknown":
                affected_users.add(ev.user)
            if ev.file_hash:
                extracted_hashes.add(ev.file_hash.lower())
            for cve in ev.cve_ids:
                cves_seen.add(cve.upper())

            blob = f"{ev.action} {ev.status} {ev.details}".lower()
            domain = ev.metadata.get("domain")
            if isinstance(domain, str) and domain:
                extracted_domains.add(domain.lower())
            for match in re.findall(r"\b[a-f0-9]{64}\b", blob):
                extracted_hashes.add(match)
            for match in re.findall(r"\b[a-z0-9.-]+\.[a-z]{2,}\b", ev.details.lower()):
                if not match[0].isdigit():
                    extracted_domains.add(match)

            ev_hits: list[str] = []
            for pattern, label, conf in self.PATTERNS:
                if re.search(pattern, blob):
                    ev_hits.append(label)
                    signals.append(f"[{ev.host}/{ev.source}] {label}")
                    max_conf = max(max_conf, conf)

            failed_attempts = int(ev.metadata.get("failed_attempts", 0) or 0)
            if failed_attempts >= 20:
                msg = f"High-volume authentication failures ({failed_attempts} attempts from {ev.source_ip})"
                ev_hits.append(msg)
                signals.append(msg)
                max_conf = max(max_conf, 0.88)

            exfil_mb = int(ev.metadata.get("bytes_transferred_mb", 0) or 0)
            if exfil_mb >= 500:
                msg = f"Anomalous outbound transfer volume ({exfil_mb} MB to {ev.dest_ip or 'external host'})"
                ev_hits.append(msg)
                signals.append(msg)
                max_conf = max(max_conf, 0.93)

            if ev_hits or ev.status.upper() in {"ALERT", "SUSPICIOUS", "BLOCKED"}:
                suspicious_events.append(
                    {
                        "event_id": ev.event_id,
                        "host": ev.host,
                        "user": ev.user,
                        "action": ev.action,
                        "hits": ev_hits or [f"Flagged status {ev.status}"],
                    }
                )

        # Deduplicate preserving order
        unique_signals = list(dict.fromkeys(signals))
        anomaly_score = round(min(1.0, max_conf + 0.03 * max(0, len(unique_signals) - 1)), 2)
        if not unique_signals:
            anomaly_score = 0.08

        summary = (
            f"Scanned {len(events)} telemetry events; identified {len(unique_signals)} behavioral anomalies "
            f"across {len(affected_assets)} host(s)."
            if unique_signals
            else f"Scanned {len(events)} telemetry events; activity consistent with normal baseline."
        )
        reasoning = (
            f"Evaluated event actions, command lines, transfer volumes, and authentication velocity. "
            f"{df_summary}"
        ).strip()

        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        trace = AgentStepTrace(
            agent_name=self.name,
            started_at=started_at,
            completed_at=utc_now_iso(),
            duration_ms=duration_ms,
            status="ALERT" if unique_signals else "CLEAR",
            summary=summary,
            signals_detected=unique_signals,
            confidence=anomaly_score,
            reasoning=reasoning,
        )
        return {
            "trace": trace,
            "anomaly_score": anomaly_score,
            "signals": unique_signals,
            "suspicious_events": suspicious_events,
            "ips": sorted(extracted_ips),
            "domains": sorted(extracted_domains),
            "hashes": sorted(extracted_hashes),
            "sources": sorted(sources_seen),
            "affected_assets": sorted(affected_assets),
            "affected_users": sorted(affected_users),
            "cves": sorted(cves_seen),
        }

    @staticmethod
    def _optional_pandas_summary(events: list[SecurityEvent]) -> str:
        try:
            import pandas as pd  # type: ignore

            df = pd.DataFrame([e.to_dict() for e in events])
            if df.empty:
                return ""
            top_src = df["source"].value_counts().idxmax()
            return f"Pandas distribution check: dominant source='{top_src}' across {len(df)} rows."
        except Exception:
            return f"Structured telemetry aggregation across {len(events)} events."
