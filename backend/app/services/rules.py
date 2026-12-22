"""Deterministic detection rules.

Rules complement the ML models with high-precision signatures for well-known
attack behaviours and threat-intel hits. Each rule emits an ``AlertDraft`` that
the pipeline turns into an ``Alert``. Burst rules fire once per entity per
batch (at the threshold crossing) to avoid alert floods.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import unquote_plus

from app.core.constants import CATEGORY_META, TECHNIQUE_VALID_ACCOUNTS
from app.core.text import is_external_ip
from app.models import ThreatIndicator
from app.services.threat_intel import event_iocs, match_event_indicators

SUCCESS_ACTIONS = {"login_success", "accepted_login", "authentication_success"}


@dataclass
class AlertDraft:
    event_index: int
    title: str
    description: str
    severity: str
    category: str
    confidence: float
    tactic: str
    technique_id: str | None
    technique_name: str | None
    stage_order: int
    source: str
    reason: str
    explanation: dict[str, Any] = field(default_factory=dict)


def build_entities(event: dict[str, Any]) -> dict[str, list[str]]:
    """Graph-linkable entities referenced by an event."""

    iocs = event_iocs(event)
    ips = [value for value in (event.get("source_ip"), event.get("dest_ip")) if value]
    entities = {
        "ips": list(dict.fromkeys(ips)),
        "users": [event["user"]] if event.get("user") else [],
        "hosts": [event["host"]] if event.get("host") else [],
        "domains": list(dict.fromkeys(iocs.get("domain", []))),
    }
    return entities


def _meta(category: str) -> dict[str, Any]:
    return CATEGORY_META[category]


def _draft(
    event_index: int,
    category: str,
    title: str,
    description: str,
    *,
    severity: str | None = None,
    confidence: float,
    source: str = "rule",
    reason: str,
    explanation: dict[str, Any] | None = None,
    technique_override: dict[str, str] | None = None,
) -> AlertDraft:
    meta = _meta(category)
    technique_id = meta["technique_id"] or None
    technique_name = meta["technique_name"] or None
    tactic = meta["tactic"]
    if technique_override:
        technique_id = technique_override.get("technique_id", technique_id)
        technique_name = technique_override.get("technique_name", technique_name)
        tactic = technique_override.get("tactic", tactic)
    return AlertDraft(
        event_index=event_index,
        title=title,
        description=description,
        severity=severity or meta["base_severity"],
        category=category,
        confidence=round(confidence, 2),
        tactic=tactic,
        technique_id=technique_id,
        technique_name=technique_name,
        stage_order=int(meta["stage_order"]),
        source=source,
        reason=reason,
        explanation=explanation or {},
    )


def _web_attack_label(message: str) -> str:
    # Inspect both the raw request and its URL-decoded form so percent-encoded
    # payloads (e.g. ``%27%20UNION%20SELECT``) are classified correctly.
    lowered = f"{message}\n{unquote_plus(message)}".lower()
    if any(token in lowered for token in ("union select", "or 1=1", "or '1'='1", "sleep(", "information_schema")):
        return "SQL injection"
    if "<script" in lowered or "javascript:" in lowered:
        return "Cross-site scripting"
    if any(token in lowered for token in ("jndi:ldap", "jndi:rmi", "${jndi")):
        return "JNDI/LDAP injection"
    if any(token in lowered for token in ("../", "%2e%2e", "/etc/passwd", "php://")):
        return "Path traversal / local file inclusion"
    if any(token in lowered for token in (";wget", ";curl", "|whoami", "| whoami", "$(", "`id", "`whoami")):
        return "Command injection"
    if any(token in lowered for token in ("sqlmap", "nikto", "nmap", "masscan", "gobuster", "dirbuster", "wpscan")):
        return "Automated web scanning"
    return "malicious request"


def evaluate_rules(
    events: list[dict[str, Any]],
    features_list: list[dict[str, float]],
    indicators: dict[str, ThreatIndicator],
) -> list[AlertDraft]:
    """Run all deterministic rules over a chronologically sorted batch."""

    drafts: list[AlertDraft] = []
    fired: set[tuple[Any, ...]] = set()
    order = sorted(range(len(events)), key=lambda idx: events[idx]["timestamp"])

    # Rolling state for lateral-movement rule (successful logins per user -> distinct hosts, 10 min).
    login_hosts: dict[str, deque[tuple[datetime, str]]] = defaultdict(deque)
    lateral_window = timedelta(minutes=10)

    for index in order:
        event = events[index]
        features = features_list[index]
        action = str(event.get("action") or "").lower()
        message = str(event.get("message") or "")
        src_ip = event.get("source_ip") or "unknown"
        dest_ip = event.get("dest_ip") or "unknown"
        timestamp: datetime = event["timestamp"]

        # ------------------------------------------------------------ brute force
        if features.get("failed_logins_5m", 0) >= 6 and ("brute", src_ip) not in fired:
            fired.add(("brute", src_ip))
            count = int(features["failed_logins_5m"])
            unique_users = int(features.get("unique_users_5m", 1))
            # Six failures against a single account is routine brute force; a burst spread over
            # five or more accounts looks like password spraying and is raised to critical.
            spray = unique_users >= 5
            drafts.append(
                _draft(
                    index,
                    "brute_force",
                    (f"Password spraying from {src_ip}" if spray else f"Credential brute force from {src_ip}"),
                    f"{count} failed authentication attempts from {src_ip} within 5 minutes, targeting "
                    f"{unique_users} account(s) on {event.get('host') or 'a protected host'}.",
                    severity="critical" if spray else "high",
                    confidence=0.90,
                    reason="failed_logins_5m >= 6",
                )
            )

        if features.get("login_success_after_fail", 0) >= 1:
            key = ("cred_compromise", src_ip, event.get("user"))
            if key not in fired:
                fired.add(key)
                user = event.get("user") or "an account"
                attempts = int(features.get("failed_logins_5m", 0))
                drafts.append(
                    _draft(
                        index,
                        "brute_force",
                        f"Credential compromise: {user} authenticated after repeated failures",
                        f"Successful login for {user} from {src_ip} on {event.get('host') or 'host'} followed "
                        f"{attempts} failed attempts inside the 5-minute window. Treat the account as compromised.",
                        severity="critical",
                        confidence=0.92,
                        reason="login_success_after_fail == 1",
                        technique_override=TECHNIQUE_VALID_ACCOUNTS,
                    )
                )

        # --------------------------------------------------------------- port scan
        distinct_ports = int(features.get("distinct_dest_ports_5m", 0))
        if distinct_ports >= 12 and ("scan", src_ip) not in fired:
            fired.add(("scan", src_ip))
            destinations = int(features.get("distinct_destinations_5m", 1))
            # Sweeping several hosts is more serious than probing a single one.
            severity = "high" if destinations >= 2 else "medium"
            drafts.append(
                _draft(
                    index,
                    "port_scan",
                    f"Network port scan from {src_ip}",
                    f"{src_ip} probed {distinct_ports} distinct destination ports against "
                    f"{destinations} host(s) within 5 minutes.",
                    severity=severity,
                    confidence=0.90,
                    reason="distinct_dest_ports_5m >= 12",
                )
            )

        # -------------------------------------------------------------- web attack
        web_score = float(features.get("web_attack_score", 0.0))
        if web_score >= 0.6:
            key = ("web", src_ip, dest_ip)
            if key not in fired:
                fired.add(key)
                label = _web_attack_label(message)
                drafts.append(
                    _draft(
                        index,
                        "web_attack",
                        f"Web exploitation attempt from {src_ip}: {label}",
                        f"{src_ip} sent a request matching {label} signatures to "
                        f"{event.get('host') or dest_ip}. Payload indicators were observed in the request.",
                        severity="high",
                        confidence=0.90 if web_score >= 1.0 else 0.80,
                        reason="web_attack_score >= 0.6",
                    )
                )

        # ------------------------------------------------------ privilege escalation
        privileged = features.get("privileged_action", 0) >= 1
        suspicious = float(features.get("suspicious_process_score", 0.0))
        if privileged and suspicious >= 0.5:
            identity = event.get("user") or "unknown user"
            key = ("privesc", event.get("host"), identity, message[:80])
            if key not in fired:
                fired.add(key)
                drafts.append(
                    _draft(
                        index,
                        "privilege_escalation",
                        f"Privileged command execution on {event.get('host') or 'host'} by {identity}",
                        f"Account {identity} executed a suspicious elevated command"
                        + (f" on {event.get('host')}" if event.get("host") else "")
                        + f": {message[:180]}",
                        severity="high",
                        confidence=0.88,
                        reason="privileged_action == 1 and suspicious_process_score >= 0.5",
                    )
                )
        elif suspicious >= 1.0 and action not in {"web_request"}:
            identity = event.get("user") or "unknown user"
            key = ("susp_cmd", event.get("host"), identity, message[:80])
            if key not in fired:
                fired.add(key)
                drafts.append(
                    _draft(
                        index,
                        "privilege_escalation",
                        f"Suspicious process execution on {event.get('host') or 'host'}",
                        f"A high-risk process/command pattern was observed for {identity}: {message[:180]}",
                        severity="high",
                        confidence=0.84,
                        reason="suspicious_process_score >= 1.0",
                        technique_override={
                            "technique_id": "T1059",
                            "technique_name": "Command and Scripting Interpreter",
                            "tactic": "Execution",
                        },
                    )
                )

        # --------------------------------------------------------- data exfiltration
        bytes_out_mb = float(features.get("bytes_out_mb", 0.0))
        out_in_ratio = float(features.get("out_in_ratio", 0.0))
        if bytes_out_mb >= 50 and out_in_ratio >= 3:
            key = ("exfil", src_ip, dest_ip, event.get("host"))
            if key not in fired:
                fired.add(key)
                drafts.append(
                    _draft(
                        index,
                        "data_exfiltration",
                        f"Large outbound data transfer to {dest_ip}",
                        f"{event.get('host') or src_ip} transferred {bytes_out_mb:,.1f} MB to {dest_ip} "
                        f"({out_in_ratio:.1f}x more outbound than inbound) in one session. "
                        "Volume and directionality are consistent with data exfiltration.",
                        severity="critical",
                        confidence=0.93,
                        reason="bytes_out_mb >= 50 and out_in_ratio >= 3",
                    )
                )

        # ---------------------------------------------------------- lateral movement
        if action in SUCCESS_ACTIONS and event.get("user") and event.get("host"):
            user = str(event["user"])
            entries = login_hosts[user]
            cutoff = timestamp - lateral_window
            while entries and entries[0][0] < cutoff:
                entries.popleft()
            entries.append((timestamp, str(event["host"])))
            hosts = {host for _, host in entries}
            if len(hosts) >= 3 and ("lateral", user) not in fired:
                fired.add(("lateral", user))
                host_list = ", ".join(sorted(hosts))
                drafts.append(
                    _draft(
                        index,
                        "lateral_movement",
                        f"Lateral movement: {user} authenticated to {len(hosts)} hosts within 10 minutes",
                        f"Account {user} successfully authenticated to multiple hosts ({host_list}) inside a "
                        "10-minute window, indicating credential reuse across the environment.",
                        severity="high",
                        confidence=0.86,
                        reason="successful logins by one account to >= 3 distinct hosts in 10 minutes",
                    )
                )

        # --------------------------------------------------- threat intelligence hits
        for indicator in match_event_indicators(event, indicators):
            threat_type = indicator.threat_type
            if threat_type == "c2":
                category = "malware_beacon"
                severity = "critical" if indicator.confidence >= 90 else "high"
                context = "command-and-control infrastructure"
            elif threat_type == "exfiltration":
                category = "data_exfiltration"
                severity = "critical"
                context = "exfiltration infrastructure"
            elif threat_type == "brute_force":
                category = "brute_force"
                severity = "high"
                context = "credential-attack infrastructure"
            elif threat_type == "scanner":
                category = "port_scan"
                severity = "medium"
                context = "reconnaissance infrastructure"
            elif threat_type == "phishing":
                category = "phishing"
                severity = "high"
                context = "phishing infrastructure"
            elif threat_type == "malware":
                category = "malware"
                severity = "critical" if indicator.confidence >= 90 else "high"
                context = "malware indicator"
            else:
                category = "anomalous_activity"
                severity = "high"
                context = "threat-intelligence indicator"
            key = ("intel", category, src_ip, event.get("host"))
            if key in fired:
                continue
            # A behavioural rule already explained this event with the same category.
            if any(draft.event_index == index and draft.category == category for draft in drafts):
                continue
            fired.add(key)
            evidence_context = event.get("source_ip") or event.get("host") or "observed event"
            drafts.append(
                _draft(
                    index,
                    category,
                    f"Threat intel hit: {indicator.value} ({threat_type})",
                    f"Event from {evidence_context} references {indicator.indicator_type} `{indicator.value}`, "
                    f"which appears in {indicator.source} as {context} with {indicator.confidence}% confidence. "
                    f"{indicator.description}",
                    severity=severity,
                    confidence=min(0.99, max(0.6, indicator.confidence / 100.0)),
                    source="threat_intel",
                    reason=f"indicator match ({indicator.indicator_type})",
                    explanation={
                        "matched_indicator": {
                            "indicator_type": indicator.indicator_type,
                            "value": indicator.value,
                            "threat_type": indicator.threat_type,
                            "confidence": indicator.confidence,
                            "source": indicator.source,
                            "description": indicator.description,
                            "tags": list(indicator.tags or []),
                        }
                    },
                )
            )

    return drafts


def category_display(category: str) -> str:
    return CATEGORY_META.get(category, {}).get("label", category.replace("_", " ").title())


def is_external_entity(ip: str) -> bool:
    return is_external_ip(ip)
