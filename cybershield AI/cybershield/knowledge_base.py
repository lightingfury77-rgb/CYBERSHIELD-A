"""Built-in MITRE ATT&CK, Threat Intelligence, CVE, and Asset Knowledge Base."""

from __future__ import annotations

from typing import Any

MITRE_TECHNIQUES: dict[str, dict[str, str]] = {
    "T1110": {
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversaries use brute force techniques to gain access to accounts when passwords are unknown.",
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Initial Access / Persistence",
        "description": "Adversaries obtain and abuse credentials of existing accounts to gain access or persist.",
    },
    "T1566": {
        "name": "Phishing",
        "tactic": "Initial Access",
        "description": "Adversaries send phishing messages with malicious links or attachments to gain access.",
    },
    "T1566.002": {
        "name": "Spearphishing Link",
        "tactic": "Initial Access",
        "description": "Adversaries send spearphishing emails with malicious URLs to harvest credentials or deliver payloads.",
    },
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": "Adversaries abuse command and script interpreters (PowerShell, Bash, Python) to execute commands.",
    },
    "T1059.001": {
        "name": "PowerShell",
        "tactic": "Execution",
        "description": "Adversaries abuse PowerShell commands and encoded scripts for execution.",
    },
    "T1021": {
        "name": "Remote Services",
        "tactic": "Lateral Movement",
        "description": "Adversaries use valid accounts to log into a service (SSH, RDP, SMB) for lateral movement.",
    },
    "T1041": {
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "description": "Adversaries steal data by exfiltrating it over an existing command and control channel.",
    },
    "T1071": {
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "description": "Adversaries communicate using OSI application layer protocols (HTTPS/DNS) to blend with normal traffic.",
    },
    "T1190": {
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "description": "Adversaries exploit a weakness in an Internet-facing computer or program.",
    },
    "T1548": {
        "name": "Abuse Elevation Control Mechanism",
        "tactic": "Privilege Escalation",
        "description": "Adversaries circumvent mechanisms designed to control elevate privileges (sudo, UAC).",
    },
    "T1486": {
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "description": "Adversaries encrypt data on target systems to interrupt availability (ransomware).",
    },
    "T1046": {
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": "Adversaries scan ports and services on remote hosts to enumerate potential targets.",
    },
}

THREAT_INTEL_IPS: dict[str, dict[str, Any]] = {
    "185.220.101.45": {
        "reputation": "MALICIOUS",
        "confidence": 0.94,
        "actor": "APT-Tor-Exit / Credential Stuffing Cluster",
        "geolocation": "Frankfurt, Germany (DE)",
        "asn": "AS205100 (F3 Netze e.V.)",
        "tags": ["tor-exit", "ssh-bruteforce", "credential-stuffing"],
    },
    "45.155.205.91": {
        "reputation": "MALICIOUS",
        "confidence": 0.96,
        "actor": "LockBit / Ransomware C2 Infrastructure",
        "geolocation": "Moscow, Russia (RU)",
        "asn": "AS49505 (Selectel)",
        "tags": ["c2", "ransomware", "cobalt-strike"],
    },
    "91.214.124.77": {
        "reputation": "SUSPICIOUS",
        "confidence": 0.82,
        "actor": "Automated Scanner Botnet",
        "geolocation": "Bucharest, Romania (RO)",
        "asn": "AS9009 (M247 Europe)",
        "tags": ["scanner", "cve-probing"],
    },
    "198.51.100.66": {
        "reputation": "MALICIOUS",
        "confidence": 0.91,
        "actor": "PhishKit AiTM Proxy Node",
        "geolocation": "Amsterdam, Netherlands (NL)",
        "asn": "AS202422 (Private Layer)",
        "tags": ["phishing", "aitm-proxy", "token-theft"],
    },
    "203.0.113.42": {
        "reputation": "MALICIOUS",
        "confidence": 0.89,
        "actor": "Exfiltration Drop Server",
        "geolocation": "Singapore (SG)",
        "asn": "AS13335 (Cloud Hosting Relay)",
        "tags": ["exfiltration", "c2"],
    },
}

THREAT_INTEL_HASHES: dict[str, dict[str, Any]] = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {
        "reputation": "BENIGN_EMPTY",
        "confidence": 0.10,
        "family": "Empty File Placeholder",
        "tags": ["benign"],
    },
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08": {
        "reputation": "MALICIOUS",
        "confidence": 0.96,
        "family": "CobaltStrike Beacon Dropper (58/72 AV engines)",
        "tags": ["trojan", "beacon", "powershell-stager"],
    },
    "4a44dc15364204a80fe80e9039455cc1608281820fe2b24f1e5233ade6af1dd5": {
        "reputation": "MALICIOUS",
        "confidence": 0.98,
        "family": "LockBit 3.0 Ransomware Payload (64/72 AV engines)",
        "tags": ["ransomware", "encryptor"],
    },
    "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae": {
        "reputation": "MALICIOUS",
        "confidence": 0.91,
        "family": "AsyncRAT Credential Stealer (49/72 AV engines)",
        "tags": ["infostealer", "rat"],
    },
}

THREAT_INTEL_DOMAINS: dict[str, dict[str, Any]] = {
    "micros0ft-sso-verify.com": {
        "reputation": "MALICIOUS",
        "confidence": 0.98,
        "category": "Credential Harvesting / Lookalike",
    },
    "paypa1-security-alert.net": {
        "reputation": "MALICIOUS",
        "confidence": 0.97,
        "category": "Financial Phishing",
    },
    "campus-portal-login-auth.xyz": {
        "reputation": "MALICIOUS",
        "confidence": 0.95,
        "category": "Edu Credential Phishing",
    },
    "cdn-telemetry-sync.top": {
        "reputation": "MALICIOUS",
        "confidence": 0.92,
        "category": "C2 Beaconing Domain",
    },
    "update-packages-mirror.ru": {
        "reputation": "SUSPICIOUS",
        "confidence": 0.84,
        "category": "Unverified Payload Hosting",
    },
}

CVE_CATALOG: dict[str, dict[str, Any]] = {
    "CVE-2024-6387": {
        "title": "OpenSSH regreSSHion Remote Code Execution",
        "cvss": 8.1,
        "actively_exploited": True,
        "remediation": "Upgrade OpenSSH to 9.8p1+ or apply vendor security patch and restrict SSH ingress.",
    },
    "CVE-2024-3094": {
        "title": "XZ Utils Backdoor Supply-Chain Compromise",
        "cvss": 10.0,
        "actively_exploited": True,
        "remediation": "Downgrade/replace liblzma/xz-utils to clean 5.4.x or 5.6.2+ and rotate SSH keys.",
    },
    "CVE-2023-44487": {
        "title": "HTTP/2 Rapid Reset Denial of Service",
        "cvss": 7.5,
        "actively_exploited": True,
        "remediation": "Apply web server/proxy patches and enforce HTTP/2 stream concurrency limits.",
    },
    "CVE-2024-21626": {
        "title": "runc Container Escape via Working Directory FD Leak",
        "cvss": 8.6,
        "actively_exploited": True,
        "remediation": "Update containerd/runc to patched release and audit privileged container workloads.",
    },
    "CVE-2021-44228": {
        "title": "Apache Log4j2 Remote Code Execution (Log4Shell)",
        "cvss": 10.0,
        "actively_exploited": True,
        "remediation": "Upgrade Log4j2 to >= 2.17.1 and block outbound LDAP/RMI egress.",
    },
}

ASSET_INVENTORY: dict[str, dict[str, Any]] = {
    "prod-auth-01": {
        "criticality": "CRITICAL",
        "weight": 1.25,
        "role": "Identity & SSO Server",
        "os": "Ubuntu 22.04",
        "missing_patches": ["USN-6855-1 (OpenSSH security update)"],
        "weak_configs": ["Legacy SSO session tokens accepted without FIDO2 step-up"],
        "exposed_services": ["TCP/22 (OpenSSH)", "TCP/443 (SSO Portal)"],
    },
    "fin-db-01": {
        "criticality": "CRITICAL",
        "weight": 1.30,
        "role": "Finance PostgreSQL Primary",
        "os": "RHEL 9",
        "missing_patches": ["RHSA-2024:3120 (container-tools / runc)"],
        "weak_configs": ["Service account svc_backup has passwordless sudo rule"],
        "exposed_services": ["TCP/5432 (PostgreSQL)", "TCP/22 (SSH)"],
    },
    "web-edge-02": {
        "criticality": "HIGH",
        "weight": 1.15,
        "role": "Public API Gateway",
        "os": "Debian 12",
        "missing_patches": ["DSA-5724-1 (openssh-server 9.2p1 -> 9.8p1)"],
        "weak_configs": ["SSH PasswordAuthentication enabled on public interface"],
        "exposed_services": ["TCP/22 (OpenSSH)", "TCP/80 (HTTP)", "TCP/443 (HTTPS)"],
    },
    "ws-hr-14": {
        "criticality": "MEDIUM",
        "weight": 1.00,
        "role": "HR Workstation",
        "os": "Windows 11",
        "missing_patches": ["KB5039212 (Windows Cumulative Security Update)"],
        "weak_configs": ["PowerShell Constrained Language Mode not enforced"],
        "exposed_services": ["TCP/445 (SMB internal)"],
    },
    "ws-student-07": {
        "criticality": "LOW",
        "weight": 0.90,
        "role": "Lab Workstation",
        "os": "Windows 11",
        "missing_patches": [],
        "weak_configs": [],
        "exposed_services": [],
    },
    "dev-k8s-node-03": {
        "criticality": "HIGH",
        "weight": 1.10,
        "role": "Kubernetes Worker",
        "os": "Ubuntu 24.04",
        "missing_patches": [],
        "weak_configs": [],
        "exposed_services": ["TCP/10250 (Kubelet internal)"],
    },
}

LEGITIMATE_BRAND_DOMAINS: list[str] = [
    "microsoft.com",
    "google.com",
    "paypal.com",
    "github.com",
    "okta.com",
    "amazon.com",
    "apple.com",
    "university.edu",
]
