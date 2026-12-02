"""Vulnerability Assessment & Risk Prioritization Agent."""

from __future__ import annotations

import time
from typing import Any

from ..knowledge_base import ASSET_INVENTORY, CVE_CATALOG
from ..models import (
    AgentStepTrace,
    ConfigExposureFinding,
    MitreMapping,
    Severity,
    VulnerabilityFinding,
    utc_now_iso,
)


class VulnerabilityRiskAgent:
    """Assesses CVEs, asset criticality, and calculates unified 0-100 risk & priority."""

    name = "VulnerabilityRiskAgent"

    def run(
        self,
        *,
        cves: list[str],
        affected_assets: list[str],
        anomaly_score: float,
        phishing_score: float,
        intel_boost: float,
        mitre_mappings: list[MitreMapping],
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        started_at = utc_now_iso()

        vuln_findings: list[VulnerabilityFinding] = []
        max_cvss = 0.0
        primary_asset = affected_assets[0] if affected_assets else "monitored-network"

        for cve_id in cves:
            entry = CVE_CATALOG.get(cve_id.upper())
            if entry:
                cvss = float(entry["cvss"])
                max_cvss = max(max_cvss, cvss)
                vuln_findings.append(
                    VulnerabilityFinding(
                        cve_id=cve_id.upper(),
                        title=entry["title"],
                        cvss_score=cvss,
                        affected_asset=primary_asset,
                        actively_exploited=bool(entry["actively_exploited"]),
                        remediation=entry["remediation"],
                    )
                )

        # Asset criticality multiplier & posture/configuration assessment
        asset_weight = 1.0
        critical_assets: list[str] = []
        config_exposures: list[ConfigExposureFinding] = []
        for asset in affected_assets:
            meta = ASSET_INVENTORY.get(asset)
            if meta:
                asset_weight = max(asset_weight, float(meta["weight"]))
                if meta["criticality"] in {"CRITICAL", "HIGH"}:
                    critical_assets.append(f"{asset} ({meta['criticality']})")
                for patch in meta.get("missing_patches", []):
                    config_exposures.append(
                        ConfigExposureFinding(
                            asset=asset,
                            finding_type="MISSING_PATCH",
                            severity="HIGH",
                            detail=patch,
                            remediation=f"Apply vendor security patch {patch} on {asset}.",
                        )
                    )
                for cfg in meta.get("weak_configs", []):
                    config_exposures.append(
                        ConfigExposureFinding(
                            asset=asset,
                            finding_type="WEAK_CONFIG",
                            severity="MEDIUM",
                            detail=cfg,
                            remediation=f"Harden configuration on {asset}: remediate '{cfg}'.",
                        )
                    )
                for svc in meta.get("exposed_services", []):
                    config_exposures.append(
                        ConfigExposureFinding(
                            asset=asset,
                            finding_type="EXPOSED_SERVICE",
                            severity="MEDIUM",
                            detail=svc,
                            remediation=f"Restrict ingress firewall rules for {svc} on {asset}.",
                        )
                    )

        # Multi-factor risk score (0-100)
        base_threat = max(anomaly_score, phishing_score) * 52.0
        intel_component = intel_boost * 20.0
        mitre_component = min(18.0, len(mitre_mappings) * 4.5)
        cve_component = (max_cvss / 10.0) * 15.0
        raw_score = (base_threat + intel_component + mitre_component + cve_component) * asset_weight
        risk_score = max(5, min(99, int(round(raw_score))))

        # Keep benign low-signal traffic firmly LOW
        if anomaly_score < 0.25 and phishing_score < 0.30 and not vuln_findings and intel_boost == 0.0:
            risk_score = min(risk_score, 18)

        severity = self._score_to_severity(risk_score)

        signals: list[str] = []
        if vuln_findings:
            signals.extend([f"{v.cve_id} (CVSS {v.cvss_score})" for v in vuln_findings])
        if critical_assets:
            signals.append(f"High-value asset exposure: {', '.join(critical_assets)}")
        signals.append(f"Computed risk score {risk_score}/100 ({severity})")

        summary = (
            f"Prioritized incident as {severity} (Risk Score {risk_score}/100) with "
            f"{len(vuln_findings)} CVE exposure(s) and asset criticality weight {asset_weight:.2f}x."
        )
        reasoning = (
            "Weighted behavioral anomaly confidence, phishing score, IOC threat-intel confidence, "
            "MITRE ATT&CK kill-chain breadth, CVSS severity, and target asset criticality."
        )

        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        trace = AgentStepTrace(
            agent_name=self.name,
            started_at=started_at,
            completed_at=utc_now_iso(),
            duration_ms=duration_ms,
            status="ALERT" if severity in {"CRITICAL", "HIGH"} else "CLEAR",
            summary=summary,
            signals_detected=signals,
            confidence=round(risk_score / 100.0, 2),
            reasoning=reasoning,
        )
        return {
            "trace": trace,
            "risk_score": risk_score,
            "severity": severity,
            "vulnerabilities": vuln_findings,
            "config_exposures": config_exposures,
            "asset_weight": asset_weight,
        }

    @staticmethod
    def _score_to_severity(score: int) -> Severity:
        if score >= 80:
            return "CRITICAL"
        if score >= 60:
            return "HIGH"
        if score >= 35:
            return "MEDIUM"
        return "LOW"
