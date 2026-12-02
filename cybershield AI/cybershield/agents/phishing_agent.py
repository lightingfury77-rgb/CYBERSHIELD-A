"""Phishing & Social Engineering Detection Agent."""

from __future__ import annotations

import difflib
import re
import time
from typing import Any
from urllib.parse import urlparse

from ..knowledge_base import LEGITIMATE_BRAND_DOMAINS, THREAT_INTEL_DOMAINS
from ..models import AgentStepTrace, PhishingSubmission, utc_now_iso


class PhishingAnalysisAgent:
    """Analyzes suspicious emails, headers, URLs, and social-engineering lures."""

    name = "PhishingAnalysisAgent"

    URGENCY_PHRASES = [
        "urgent",
        "suspended",
        "within 2 hours",
        "immediately",
        "account will be locked",
        "verify your password",
        "mfa token",
        "wire transfer",
        "action required",
        "password expired",
    ]

    RISKY_TLDS = (".xyz", ".top", ".ru", ".tk", ".ml", ".click", ".zip")
    RISKY_ATTACHMENTS = (".html", ".htm", ".iso", ".lnk", ".js", ".vbs", ".exe", ".xlsm")

    def run(self, submission: PhishingSubmission | None) -> dict[str, Any]:
        t0 = time.perf_counter()
        started_at = utc_now_iso()

        if submission is None:
            trace = AgentStepTrace(
                agent_name=self.name,
                started_at=started_at,
                completed_at=utc_now_iso(),
                duration_ms=1,
                status="SKIPPED",
                summary="No email/phishing artifact in this ingestion batch.",
                confidence=0.0,
                reasoning="Phishing branch bypassed because input contained telemetry logs only.",
            )
            return {
                "trace": trace,
                "is_phishing": False,
                "phishing_score": 0.0,
                "signals": [],
                "domains": [],
            }

        signals: list[str] = []
        domains: set[str] = set()
        score = 0.0

        sender_domain = self._extract_email_domain(submission.sender)
        reply_domain = self._extract_email_domain(submission.reply_to)
        if sender_domain:
            domains.add(sender_domain)
        if reply_domain:
            domains.add(reply_domain)

        # 1. Email Authentication (SPF/DKIM/DMARC)
        auth_fails = [
            name
            for name, val in (
                ("SPF", submission.spf_result),
                ("DKIM", submission.dkim_result),
                ("DMARC", submission.dmarc_result),
            )
            if val.lower() in {"fail", "softfail"}
        ]
        if auth_fails:
            signals.append(f"Email authentication failed: {', '.join(auth_fails)}")
            score += 0.25

        if sender_domain and reply_domain and sender_domain != reply_domain:
            signals.append(f"Sender/Reply-To domain mismatch ({sender_domain} vs {reply_domain})")
            score += 0.15

        # 2. Lookalike / Typosquatting & Threat Intel Domain Checks
        urls = list(submission.urls)
        urls.extend(re.findall(r"https?://[^\s<>'\"]+", submission.body))
        for url in urls:
            parsed = urlparse(url)
            host = parsed.netloc.lower().split(":")[0]
            if host:
                domains.add(host)

        for dom in list(domains):
            if dom in THREAT_INTEL_DOMAINS:
                info = THREAT_INTEL_DOMAINS[dom]
                signals.append(f"Known malicious phishing domain '{dom}' ({info['category']})")
                score += 0.45
            else:
                spoof_target = self._detect_lookalike(dom)
                if spoof_target:
                    signals.append(f"Lookalike / typosquatting domain '{dom}' impersonating '{spoof_target}'")
                    score += 0.35
            if dom.endswith(self.RISKY_TLDS):
                signals.append(f"High-risk TLD observed on domain '{dom}'")
                score += 0.10

        # 3. Social engineering & urgency language
        text_blob = f"{submission.subject} {submission.body}".lower()
        hits = [p for p in self.URGENCY_PHRASES if p in text_blob]
        if hits:
            signals.append(f"Credential-harvesting / urgency lure phrases: {', '.join(hits[:4])}")
            score += min(0.25, 0.08 * len(hits))

        # 4. Suspicious attachments & user report signal
        for att in submission.attachments:
            if att.lower().endswith(self.RISKY_ATTACHMENTS):
                signals.append(f"High-risk attachment type '{att}' (HTML smuggling / script risk)")
                score += 0.20

        if submission.reported_by_user:
            signals.append("Escalated via employee 'Report Phishing' button (human sensor)")
            score += 0.05

        final_score = round(min(1.0, score), 2)
        sender_rep = "POOR (Malicious/Failed Auth)" if final_score >= 0.65 else ("SUSPICIOUS" if final_score >= 0.45 else "TRUSTED")
        is_phishing = final_score >= 0.45
        unique_signals = list(dict.fromkeys(signals))

        summary = (
            f"Detected high-confidence phishing attempt (score {final_score:.2f}) from '{submission.sender}'."
            if is_phishing
            else f"Email '{submission.subject}' assessed as low phishing risk (score {final_score:.2f})."
        )
        reasoning = (
            "Inspected SPF/DKIM/DMARC alignment, domain similarity against protected brands, "
            "embedded URLs, attachment extensions, and social-engineering urgency cues."
        )

        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        trace = AgentStepTrace(
            agent_name=self.name,
            started_at=started_at,
            completed_at=utc_now_iso(),
            duration_ms=duration_ms,
            status="ALERT" if is_phishing else "CLEAR",
            summary=summary,
            signals_detected=unique_signals,
            confidence=final_score,
            reasoning=reasoning,
        )
        return {
            "trace": trace,
            "is_phishing": is_phishing,
            "phishing_score": final_score,
            "signals": unique_signals,
            "domains": sorted(domains),
        }

    @staticmethod
    def _extract_email_domain(addr: str) -> str:
        if "@" not in addr:
            return ""
        return addr.split("@", 1)[1].strip().lower()

    @staticmethod
    def _detect_lookalike(domain: str) -> str | None:
        normalized = (
            domain.replace("0", "o")
            .replace("1", "l")
            .replace("rn", "m")
            .replace("-", "")
        )
        for brand in LEGITIMATE_BRAND_DOMAINS:
            brand_stem = brand.split(".")[0]
            if domain == brand or domain.endswith("." + brand):
                continue
            if brand_stem in normalized and brand_stem not in domain:
                return brand
            ratio = difflib.SequenceMatcher(None, domain.split(".")[0], brand_stem).ratio()
            if ratio >= 0.78:
                return brand
        return None
