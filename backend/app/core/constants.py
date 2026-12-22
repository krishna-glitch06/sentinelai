"""Shared constants: feature contract, MITRE mapping, severity ordering."""

from __future__ import annotations

from typing import Any

# ---------------------------------------------------------------------------
# Feature contract — ORDER IS PART OF THE MODEL CONTRACT. Do not reorder
# without retraining the classifier/anomaly detector.
# ---------------------------------------------------------------------------
FEATURES: list[dict[str, str]] = [
    {
        "name": "failed_logins_5m",
        "label": "Failed logins (5m)",
        "description": "Failed authentication attempts from the same source IP in the trailing 5-minute window.",
    },
    {
        "name": "login_success_after_fail",
        "label": "Success after failures",
        "description": "1 when a successful login follows at least three failed attempts from the same source within 5 minutes.",
    },
    {
        "name": "distinct_dest_ports_5m",
        "label": "Distinct destination ports (5m)",
        "description": "Number of unique destination ports contacted by the source IP in 5 minutes.",
    },
    {
        "name": "distinct_destinations_5m",
        "label": "Distinct destinations (5m)",
        "description": "Number of unique destination hosts contacted by the source IP in 5 minutes.",
    },
    {
        "name": "connection_count_5m",
        "label": "Connections to destination (5m)",
        "description": "Number of connections from the source IP to the same destination in 5 minutes.",
    },
    {
        "name": "bytes_out_mb",
        "label": "Outbound volume (MB)",
        "description": "Megabytes sent by the event.",
    },
    {
        "name": "bytes_in_mb",
        "label": "Inbound volume (MB)",
        "description": "Megabytes received by the event.",
    },
    {
        "name": "out_in_ratio",
        "label": "Outbound / inbound ratio",
        "description": "Ratio of outbound to inbound bytes, clipped to 100.",
    },
    {
        "name": "duration_sec",
        "label": "Connection duration (s)",
        "description": "Duration of the observed session or flow in seconds.",
    },
    {
        "name": "dest_port_risk",
        "label": "Destination port risk",
        "description": "Prior risk weight for the destination port (management and database ports score higher).",
    },
    {
        "name": "privileged_action",
        "label": "Privileged action",
        "description": "1 when the event records a privileged command or privilege change.",
    },
    {
        "name": "suspicious_process_score",
        "label": "Suspicious process score",
        "description": "Heuristic score for process and command patterns associated with abuse.",
    },
    {
        "name": "web_attack_score",
        "label": "Web attack score",
        "description": "Heuristic score for SQLi, XSS, traversal, command injection and scanner signatures.",
    },
    {
        "name": "off_hours",
        "label": "Off-hours activity",
        "description": "1 when the event occurred outside 06:00–22:00 UTC.",
    },
    {
        "name": "external_source",
        "label": "External source",
        "description": "1 when the source IP is a public (non-private) address.",
    },
    {
        "name": "auth_failure_ratio_5m",
        "label": "Auth failure ratio (5m)",
        "description": "Share of authentication events from the source IP that failed in 5 minutes.",
    },
    {
        "name": "unique_users_5m",
        "label": "Distinct target users (5m)",
        "description": "Number of distinct usernames targeted from the source IP in 5 minutes.",
    },
]

FEATURE_NAMES: list[str] = [feature["name"] for feature in FEATURES]
FEATURE_LABELS: dict[str, str] = {feature["name"]: feature["label"] for feature in FEATURES}
FEATURE_DESCRIPTIONS: dict[str, str] = {feature["name"]: feature["description"] for feature in FEATURES}

# ---------------------------------------------------------------------------
# Attack taxonomy / MITRE ATT&CK mapping
# ---------------------------------------------------------------------------
CATEGORY_META: dict[str, dict[str, Any]] = {
    "port_scan": {
        "label": "Network Reconnaissance",
        "short": "Port Scan",
        "tactic": "Discovery",
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "base_severity": "medium",
        "stage_order": 1,
    },
    "web_attack": {
        "label": "Web Exploitation",
        "short": "Web Attack",
        "tactic": "Initial Access",
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "base_severity": "high",
        "stage_order": 2,
    },
    "brute_force": {
        "label": "Credential Attack",
        "short": "Brute Force",
        "tactic": "Credential Access",
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "base_severity": "high",
        "stage_order": 3,
    },
    "privilege_escalation": {
        "label": "Privilege Escalation",
        "short": "Privilege Escalation",
        "tactic": "Privilege Escalation",
        "technique_id": "T1548",
        "technique_name": "Abuse Elevation Control Mechanism",
        "base_severity": "high",
        "stage_order": 4,
    },
    "lateral_movement": {
        "label": "Lateral Movement",
        "short": "Lateral Movement",
        "tactic": "Lateral Movement",
        "technique_id": "T1021",
        "technique_name": "Remote Services",
        "base_severity": "high",
        "stage_order": 5,
    },
    "malware_beacon": {
        "label": "C2 Beaconing",
        "short": "C2 Beacon",
        "tactic": "Command and Control",
        "technique_id": "T1071",
        "technique_name": "Application Layer Protocol",
        "base_severity": "high",
        "stage_order": 6,
    },
    "data_exfiltration": {
        "label": "Data Exfiltration",
        "short": "Data Exfiltration",
        "tactic": "Exfiltration",
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
        "base_severity": "critical",
        "stage_order": 7,
    },
    "phishing": {
        "label": "Phishing",
        "short": "Phishing",
        "tactic": "Initial Access",
        "technique_id": "T1566",
        "technique_name": "Phishing",
        "base_severity": "high",
        "stage_order": 2,
    },
    "malware": {
        "label": "Malware Execution",
        "short": "Malware",
        "tactic": "Execution",
        "technique_id": "T1204",
        "technique_name": "User Execution",
        "base_severity": "high",
        "stage_order": 5,
    },
    "anomalous_activity": {
        "label": "Unclassified Anomaly",
        "short": "Anomaly",
        "tactic": "Anomaly",
        "technique_id": "",
        "technique_name": "Unclassified anomaly",
        "base_severity": "medium",
        "stage_order": 0,
    },
    "benign": {
        "label": "Benign",
        "short": "Benign",
        "tactic": "None",
        "technique_id": "",
        "technique_name": "",
        "base_severity": "low",
        "stage_order": 0,
    },
}

CLASSIFIER_CLASSES: list[str] = [
    "benign",
    "port_scan",
    "web_attack",
    "brute_force",
    "privilege_escalation",
    "lateral_movement",
    "malware_beacon",
    "data_exfiltration",
]

SEVERITY_ORDER: dict[str, int] = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_SCORE: dict[str, float] = {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}

# Alternative technique mapping used when a rule is more specific than the category default.
TECHNIQUE_VALID_ACCOUNTS: dict[str, str] = {
    "technique_id": "T1078",
    "technique_name": "Valid Accounts",
    "tactic": "Initial Access",
}

# Ports considered sensitive / management-facing.
PORT_RISK: dict[int, float] = {
    21: 0.80,
    22: 0.80,
    23: 0.90,
    25: 0.60,
    53: 0.30,
    80: 0.40,
    110: 0.60,
    135: 0.70,
    139: 0.70,
    143: 0.60,
    443: 0.40,
    445: 0.90,
    1433: 0.80,
    1521: 0.80,
    3306: 0.80,
    3389: 0.90,
    5432: 0.80,
    6379: 0.90,
    8080: 0.40,
    8443: 0.40,
    9200: 0.80,
}
