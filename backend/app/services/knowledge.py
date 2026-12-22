"""Threat knowledge base: MITRE ATT&CK technique metadata and defensive playbooks.

Mitigation names follow the MITRE ATT&CK mitigations catalogue conceptually but
are kept as human-readable strings. Recommendations are written as actionable,
prioritised defensive steps used by the SOC agent and incident reports.
"""

from __future__ import annotations

from typing import Any

from app.core.constants import CATEGORY_META

# ---------------------------------------------------------------------------
# MITRE ATT&CK techniques (including the categories used by the detector)
# ---------------------------------------------------------------------------
TECHNIQUE_CATALOG: dict[str, dict[str, Any]] = {
    "T1046": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "mitigations": [
            "Segment sensitive networks from user and DMZ zones",
            "Deploy network intrusion detection/prevention signatures for scanning",
            "Disable and filter unnecessary services and ports",
        ],
    },
    "T1190": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "mitigations": [
            "Maintain a vulnerability management and patching programme",
            "Put a tuned web application firewall (WAF) in front of public apps",
            "Apply secure code review and input validation",
        ],
    },
    "T1110": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "mitigations": [
            "Enforce multi-factor authentication on all remote access",
            "Apply account lockout and rate-limiting policies",
            "Block credential guessing sources at the perimeter",
        ],
    },
    "T1110.003": {
        "technique_id": "T1110.003",
        "technique_name": "Password Spraying",
        "tactic": "Credential Access",
        "mitigations": [
            "Enforce multi-factor authentication",
            "Monitor distributed low-and-slow authentication failures",
            "Use strong password policies and breached-password screening",
        ],
    },
    "T1078": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Initial Access",
        "mitigations": [
            "Require phishing-resistant MFA for privileged and remote accounts",
            "Disable dormant accounts and review access quarterly",
            "Restrict remote login sources with conditional access",
        ],
    },
    "T1548": {
        "technique_id": "T1548",
        "technique_name": "Abuse Elevation Control Mechanism",
        "tactic": "Privilege Escalation",
        "mitigations": [
            "Apply least privilege and just-in-time elevation",
            "Restrict and audit sudoers / UAC configuration",
            "Alert on interactive shells spawned from elevated processes",
        ],
    },
    "T1059": {
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "mitigations": [
            "Enable script-block logging and application control",
            "Constrain interpreters to approved administrative workflows",
            "Monitor suspicious parent-child process relationships",
        ],
    },
    "T1021": {
        "technique_id": "T1021",
        "technique_name": "Remote Services",
        "tactic": "Lateral Movement",
        "mitigations": [
            "Segment internal networks and restrict east-west remote services",
            "Require MFA and privileged access workstations for administration",
            "Disable legacy remote protocols (e.g. SMBv1, Telnet) and restrict RDP/SSH",
        ],
    },
    "T1071": {
        "technique_id": "T1071",
        "technique_name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "mitigations": [
            "Enforce egress allow-listing and TLS inspection where appropriate",
            "Sinkhole or block known malicious domains and IPs",
            "Baseline and alert on periodic beacon-like connection patterns",
        ],
    },
    "T1041": {
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "mitigations": [
            "Deploy data loss prevention (DLP) and egress volume monitoring",
            "Restrict outbound destinations to approved services",
            "Classify and encrypt sensitive data at rest",
        ],
    },
    "T1566": {
        "technique_id": "T1566",
        "technique_name": "Phishing",
        "tactic": "Initial Access",
        "mitigations": [
            "Filter incoming mail for phishing indicators and block look-alike domains",
            "Enable MFA and conditional access",
            "Run regular phishing-awareness simulations",
        ],
    },
    "T1486": {
        "technique_id": "T1486",
        "technique_name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "mitigations": [
            "Maintain offline, immutable backups and test restores",
            "Apply ransomware protection and endpoint detection",
            "Segment networks to limit propagation",
        ],
    },
    "T1204": {
        "technique_id": "T1204",
        "technique_name": "User Execution",
        "tactic": "Execution",
        "mitigations": [
            "Block execution from untrusted paths and macro-enabled documents",
            "Use endpoint detection and response with reputation lookups",
            "Train users to report suspicious files",
        ],
    },
}

# Threat-intel feed ``threat_type`` -> category used for recommendations/mapping.
THREAT_TYPE_TO_CATEGORY: dict[str, str] = {
    "brute_force": "brute_force",
    "exfiltration": "data_exfiltration",
    "c2": "malware_beacon",
    "scanner": "port_scan",
    "malware": "malware",
    "phishing": "phishing",
}

THREAT_TYPE_TO_TECHNIQUE: dict[str, str] = {
    "brute_force": "T1110",
    "exfiltration": "T1041",
    "c2": "T1071",
    "scanner": "T1046",
    "malware": "T1204",
    "phishing": "T1566",
}

# ---------------------------------------------------------------------------
# Defensive recommendations
# ---------------------------------------------------------------------------
_IMP, _SHORT, _LONG = "Immediate", "Short-term", "Long-term"

RECOMMENDATION_CATALOG: dict[str, list[dict[str, str]]] = {
    "port_scan": [
        {"priority": _IMP, "action": "Block or rate-limit the scanning source at the perimeter firewall.", "rationale": "Stops follow-on exploitation attempts from the same infrastructure."},
        {"priority": _SHORT, "action": "Review services exposed by the scanned hosts and close anything not operationally required.", "rationale": "Reduces the attack surface the adversary can enumerate."},
        {"priority": _LONG, "action": "Add IDS/IPS scanning signatures and enforce network segmentation for management ports.", "rationale": "Detects and contains future reconnaissance earlier."},
    ],
    "web_attack": [
        {"priority": _IMP, "action": "Block the attacking source and add temporary WAF rules for the observed payload pattern.", "rationale": "Prevents immediate follow-up exploitation attempts."},
        {"priority": _SHORT, "action": "Patch or mitigate the targeted endpoint and review web/app logs for successful exploitation.", "rationale": "Confirms whether the attempt succeeded and closes the vulnerability."},
        {"priority": _LONG, "action": "Add these payloads to regression tests and run secure code review on input handling.", "rationale": "Prevents recurrence in future releases."},
    ],
    "brute_force": [
        {"priority": _IMP, "action": "Block the source IP and lock or reset credentials for targeted accounts after verifying with the owner.", "rationale": "Stops ongoing guessing and invalidates any credential that may have been compromised."},
        {"priority": _SHORT, "action": "Enforce MFA and rate limiting on the exposed authentication service (SSH/VPN/SSO).", "rationale": "Makes password guessing ineffective even if credentials leak."},
        {"priority": _LONG, "action": "Restrict remote access to bastion hosts / zero-trust access and monitor distributed attempts.", "rationale": "Reduces exposure and improves detection of low-and-slow attacks."},
    ],
    "privilege_escalation": [
        {"priority": _IMP, "action": "Isolate the affected host and revoke active sessions for the compromised account.", "rationale": "Contains the intrusion before elevated access is used for lateral movement or exfiltration."},
        {"priority": _SHORT, "action": "Audit sudoers/administrator rights and remove unnecessary shell or wildcard permissions.", "rationale": "Limits what an attacker can do with a compromised account."},
        {"priority": _LONG, "action": "Deploy just-in-time privileged access and alert on interactive shells spawned from sudo.", "rationale": "Provides auditable, time-bound elevation."},
    ],
    "lateral_movement": [
        {"priority": _IMP, "action": "Isolate compromised accounts and hosts, and reset credentials used for east-west authentication.", "rationale": "Breaks the movement path and invalidates stolen credentials."},
        {"priority": _SHORT, "action": "Restrict east-west SSH/RDP/SMB between server tiers and require MFA for administrative access.", "rationale": "Prevents a single compromised host from reaching other systems."},
        {"priority": _LONG, "action": "Implement tiered administration and centralized session logging.", "rationale": "Makes lateral movement harder to execute and easier to investigate."},
    ],
    "malware_beacon": [
        {"priority": _IMP, "action": "Isolate the beaconing host and block the destination IP/domain at egress and DNS.", "rationale": "Severs command-and-control and prevents tasking or payload downloads."},
        {"priority": _SHORT, "action": "Collect volatile evidence and scan the host for persistence; rotate credentials used on the host.", "rationale": "Determines the scope of compromise and removes persistence."},
        {"priority": _LONG, "action": "Enforce egress allow-listing and DNS filtering, and baseline periodic connection patterns.", "rationale": "Detects or prevents future C2 channels."},
    ],
    "data_exfiltration": [
        {"priority": _IMP, "action": "Block the destination, isolate the source host, and preserve network/flow evidence.", "rationale": "Stops ongoing data loss and protects forensic evidence."},
        {"priority": _SHORT, "action": "Identify what data was transferred, notify data owners/legal as required, and reset credentials used for the transfer.", "rationale": "Supports incident scoping, regulatory obligations and credential hygiene."},
        {"priority": _LONG, "action": "Deploy DLP and egress volume anomaly alerts; restrict outbound traffic to approved destinations.", "rationale": "Provides layered defenses against future exfiltration."},
    ],
    "anomalous_activity": [
        {"priority": _SHORT, "action": "Review the raw event and correlated context to confirm whether the anomaly is benign or malicious.", "rationale": "Unsupervised anomalies need analyst validation before containment."},
        {"priority": _LONG, "action": "Tune the anomaly threshold or add labelled examples for this pattern.", "rationale": "Improves precision of the anomaly model over time."},
    ],
    "malware": [
        {"priority": _IMP, "action": "Isolate affected endpoints and block the associated hashes/domains across EDR and email gateways.", "rationale": "Prevents malware execution and spread."},
        {"priority": _SHORT, "action": "Perform endpoint triage, collect samples and remove persistence mechanisms.", "rationale": "Eradicates the threat and informs scope."},
        {"priority": _LONG, "action": "Enforce application allow-listing and review phishing exposure controls.", "rationale": "Reduces the likelihood of re-infection."},
    ],
    "phishing": [
        {"priority": _IMP, "action": "Quarantine matching emails, block the sender/domain and check for credential submission.", "rationale": "Limits exposure of users who received the lure."},
        {"priority": _SHORT, "action": "Reset credentials for any user who interacted with the page and enable MFA everywhere.", "rationale": "Invalidates stolen credentials."},
        {"priority": _LONG, "action": "Tune email filtering and run targeted awareness training.", "rationale": "Reduces future click-through and credential capture."},
    ],
}

_PRIORITY_RANK = {_IMP: 0, _SHORT: 1, _LONG: 2}


def techniques_for_categories(categories: list[str]) -> list[dict[str, Any]]:
    """Return unique MITRE techniques (with mitigations) for attack categories."""

    seen: set[str] = set()
    techniques: list[dict[str, Any]] = []
    for category in categories:
        meta = CATEGORY_META.get(category, {})
        technique_id = meta.get("technique_id")
        if not technique_id or technique_id in seen:
            continue
        seen.add(technique_id)
        catalog = TECHNIQUE_CATALOG.get(technique_id, {})
        techniques.append(
            {
                "technique_id": technique_id,
                "technique_name": meta.get("technique_name") or catalog.get("technique_name", ""),
                "tactic": meta.get("tactic", ""),
                "category": category,
                "mitigations": catalog.get("mitigations", []),
            }
        )
    return techniques


def techniques_for_threat_types(threat_types: list[str]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    techniques: list[dict[str, Any]] = []
    for threat_type in threat_types:
        technique_id = THREAT_TYPE_TO_TECHNIQUE.get(threat_type)
        if not technique_id or technique_id in seen:
            continue
        catalog = TECHNIQUE_CATALOG.get(technique_id)
        if not catalog:
            continue
        seen.add(technique_id)
        techniques.append(dict(catalog))
    return techniques


def techniques_for_keywords(text: str) -> list[dict[str, Any]]:
    """Best-effort MITRE mapping for free-text research queries."""

    lowered = text.lower()
    keyword_map: list[tuple[tuple[str, ...], str]] = [
        (("brute", "password", "credential", "login", "ssh"), "T1110"),
        (("phish", "email", "lure"), "T1566"),
        (("ransom", "encrypt", "locked"), "T1486"),
        (("beacon", "c2", "command and control", "command-and-control"), "T1071"),
        (("exfil", "leak", "upload", "data loss"), "T1041"),
        (("scan", "recon", "discovery", "nmap"), "T1046"),
        (("sql", "xss", "web", "exploit", "injection"), "T1190"),
        (("privilege", "sudo", "escalat", "root"), "T1548"),
        (("lateral", "pivot", "smb", "rdp"), "T1021"),
        (("malware", "trojan", "dropper", "implant", "hash"), "T1204"),
    ]
    techniques: list[dict[str, Any]] = []
    seen: set[str] = set()
    for keywords, technique_id in keyword_map:
        if any(keyword in lowered for keyword in keywords) and technique_id not in seen:
            catalog = TECHNIQUE_CATALOG.get(technique_id)
            if catalog:
                seen.add(technique_id)
                techniques.append(dict(catalog))
    return techniques


def recommendations_for(
    categories: list[str],
    threat_types: list[str] | None = None,
) -> list[dict[str, str]]:
    """Merge, de-duplicate and priority-sort defensive recommendations."""

    keys: list[str] = list(categories)
    for threat_type in threat_types or []:
        mapped = THREAT_TYPE_TO_CATEGORY.get(threat_type)
        if mapped:
            keys.append(mapped)
    keys = list(dict.fromkeys(keys))

    merged: dict[str, dict[str, str]] = {}
    for key in keys:
        for item in RECOMMENDATION_CATALOG.get(key, []):
            if item["action"] not in merged:
                merged[item["action"]] = {
                    "priority": item["priority"],
                    "action": item["action"],
                    "rationale": item["rationale"],
                    "source": key,
                }
    # Ensure every incident gets at least one immediate action.
    if not merged:
        for item in RECOMMENDATION_CATALOG["anomalous_activity"]:
            merged[item["action"]] = {**item, "source": "anomalous_activity"}
    ordered = sorted(merged.values(), key=lambda item: (_PRIORITY_RANK.get(item["priority"], 9), item["source"]))
    return ordered
