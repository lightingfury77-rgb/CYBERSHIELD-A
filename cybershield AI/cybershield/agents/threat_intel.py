"""Threat Intelligence & MITRE ATT&CK Mapping Agent."""

from __future__ import annotations

import time
from typing import Any

from ..knowledge_base import (
    MITRE_TECHNIQUES,
    THREAT_INTEL_DOMAINS,
    THREAT_INTEL_HASHES,
    THREAT_INTEL_IPS,
)
from ..models import AgentStepTrace, MitreMapping, SecurityEvent, ThreatIntelEnrichment, utc_now_iso


class ThreatIntelAgent:
    """Correlates IOCs against threat intel feeds (IPs, geo, domains, hashes) & MITRE ATT&CK."""

    name = "ThreatIntelAgent"

    def run(
        self,
        *,
        events: list[SecurityEvent],
        ips: list[str],
        domains: list[str],
        hashes: list[str] | None = None,
        log_signals: list[str],
        phishing_signals: list[str],
        is_phishing: bool,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        started_at = utc_now_iso()

        iocs: list[str] = []
        intel_hits: list[str] = []
        enrichments: list[ThreatIntelEnrichment] = []
        mappings: dict[str, MitreMapping] = {}
        intel_boost = 0.0

        # 1. IOC Threat Feed Correlation (IPs + Geo, Domains, File Hashes)
        for ip in ips:
            if ip in THREAT_INTEL_IPS:
                meta = THREAT_INTEL_IPS[ip]
                iocs.append(f"IP:{ip}")
                geo = meta.get("geolocation", "Unknown")
                asn = meta.get("asn", "")
                intel_hits.append(
                    f"Malicious IP {ip} [{geo}] linked to {meta['actor']} (tags: {', '.join(meta['tags'])})"
                )
                enrichments.append(
                    ThreatIntelEnrichment(
                        ioc_type="IP",
                        value=ip,
                        reputation=meta["reputation"],
                        confidence=float(meta["confidence"]),
                        attribution=meta["actor"],
                        geolocation=geo,
                        asn=asn,
                        tags=list(meta["tags"]),
                    )
                )
                intel_boost = max(intel_boost, float(meta["confidence"]))

        for dom in domains:
            if dom in THREAT_INTEL_DOMAINS:
                meta = THREAT_INTEL_DOMAINS[dom]
                iocs.append(f"DOMAIN:{dom}")
                intel_hits.append(f"Malicious domain {dom} ({meta['category']})")
                enrichments.append(
                    ThreatIntelEnrichment(
                        ioc_type="DOMAIN",
                        value=dom,
                        reputation=meta["reputation"],
                        confidence=float(meta["confidence"]),
                        attribution=meta["category"],
                        tags=["malicious-domain"],
                    )
                )
                intel_boost = max(intel_boost, float(meta["confidence"]))

        for h in hashes or []:
            if h in THREAT_INTEL_HASHES:
                meta = THREAT_INTEL_HASHES[h]
                if meta["reputation"] == "MALICIOUS":
                    iocs.append(f"HASH:{h[:16]}...")
                    intel_hits.append(f"Malicious file hash {h[:16]}... -> {meta['family']}")
                    enrichments.append(
                        ThreatIntelEnrichment(
                            ioc_type="HASH",
                            value=h,
                            reputation=meta["reputation"],
                            confidence=float(meta["confidence"]),
                            attribution=meta["family"],
                            tags=list(meta["tags"]),
                        )
                    )
                    intel_boost = max(intel_boost, float(meta["confidence"]))

        # 2. MITRE ATT&CK Mapping
        def add_mitre(tech_id: str, conf: float, evidence: str) -> None:
            if tech_id not in MITRE_TECHNIQUES:
                return
            info = MITRE_TECHNIQUES[tech_id]
            existing = mappings.get(tech_id)
            if existing is None or conf > existing.confidence:
                mappings[tech_id] = MitreMapping(
                    technique_id=tech_id,
                    technique_name=info["name"],
                    tactic=info["tactic"],
                    confidence=round(conf, 2),
                    evidence=evidence,
                )

        if is_phishing or any("phish" in s.lower() or "sso link" in s.lower() for s in phishing_signals):
            add_mitre("T1566.002", 0.94, "Spearphishing lure / lookalike authentication URL")

        joined_signals = " | ".join(log_signals + [e.action + " " + e.details for e in events]).lower()

        if "brute" in joined_signals or "failed ssh" in joined_signals or "failed_attempts" in joined_signals:
            add_mitre("T1110", 0.90, "High-frequency authentication failures / brute force")
        if "impossible travel" in joined_signals or "aitm" in joined_signals or "sso_login" in joined_signals:
            add_mitre("T1078", 0.89, "Valid account abuse via stolen/AiTM session")
        if "powershell" in joined_signals or "encodedcommand" in joined_signals:
            add_mitre("T1059.001", 0.93, "Encoded PowerShell command execution")
        if "lateral" in joined_signals or "ssh_lateral" in joined_signals:
            add_mitre("T1021", 0.88, "Remote service lateral movement between internal hosts")
        if "port_scan" in joined_signals or "port scan" in joined_signals:
            add_mitre("T1046", 0.82, "Automated TCP network service discovery")
        if "exploit" in joined_signals or "cve-" in joined_signals:
            add_mitre("T1190", 0.87, "Exploit probe targeting public-facing service")
        if "priv_esc" in joined_signals or "sudo" in joined_signals:
            add_mitre("T1548", 0.91, "Privilege escalation attempt")
        if "beacon" in joined_signals or "c2" in joined_signals:
            add_mitre("T1071", 0.92, "Application-layer C2 beaconing")
        if "exfil" in joined_signals or "outbound_transfer" in joined_signals:
            add_mitre("T1041", 0.94, "Large encrypted outbound exfiltration over C2")
        if "shadow copy" in joined_signals or "ransomware" in joined_signals or "mass file rename" in joined_signals:
            add_mitre("T1486", 0.88, "Ransomware precursor / impact indicators")

        mitre_list = list(mappings.values())
        all_signals = list(dict.fromkeys(intel_hits + [f"{m.technique_id} ({m.technique_name})" for m in mitre_list]))

        summary = (
            f"Correlated {len(iocs)} threat-intel IOC(s) and mapped {len(mitre_list)} MITRE ATT&CK technique(s)."
            if (iocs or mitre_list)
            else "No known malicious IOCs or MITRE ATT&CK attack patterns matched."
        )
        reasoning = (
            "Cross-referenced extracted IPs/domains against threat intelligence feeds and "
            "aligned observed telemetry/phishing behaviors to MITRE ATT&CK kill-chain tactics."
        )

        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        trace = AgentStepTrace(
            agent_name=self.name,
            started_at=started_at,
            completed_at=utc_now_iso(),
            duration_ms=duration_ms,
            status="ALERT" if (iocs or mitre_list) else "CLEAR",
            summary=summary,
            signals_detected=all_signals,
            confidence=round(max(intel_boost, max((m.confidence for m in mitre_list), default=0.0)), 2),
            reasoning=reasoning,
        )
        return {
            "trace": trace,
            "iocs": sorted(set(iocs)),
            "enrichments": enrichments,
            "intel_hits": intel_hits,
            "mitre_mappings": mitre_list,
            "intel_boost": intel_boost,
        }
