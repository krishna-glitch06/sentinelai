"""Feature engineering for SentinelAI detection models.

Feature extraction is deterministic and works on normalized event dictionaries
(as produced by :mod:`app.services.parsers`) before they are persisted.
"""

from __future__ import annotations

import re
from collections import deque
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import unquote_plus

from app.core.constants import FEATURE_NAMES, PORT_RISK
from app.core.text import is_external_ip

WINDOW = timedelta(minutes=5)

FAILED_ACTIONS = {"failed_login", "auth_failure", "login_failed", "authentication_failure"}
SUCCESS_ACTIONS = {"login_success", "accepted_login", "authentication_success"}
PRIVILEGED_ACTIONS = {"privileged_command", "privilege_escalation", "sudo"}
PRIVILEGED_PROCESSES = {"sudo", "su", "pkexec", "runas", "doas"}

_STRONG_PROCESS_INDICATORS = (
    "mimikatz", "psexec", "powershell -enc", "powershell.exe -enc", "encodedcommand",
    "wmic ", "ncat", "netcat", "cobaltstrike", "procdump", "reg save", "vssadmin",
    "certutil", "bitsadmin", "base64 -d", "chmod +x", "/etc/shadow", "ntds.dit",
    "nc -e", "bash -i", "/dev/tcp/", "curl http", "wget http", "cat /etc/passwd",
)
_MEDIUM_PROCESS_INDICATORS = (
    "powershell", "cmd.exe", "bash -c", "/bin/bash", "sh -c", "/bin/sh", "python -c",
    "perl -e", "chmod ", "whoami", "net user", "net localgroup", "systemctl stop",
)
_WEB_SIGNATURES = [
    r"union\s+(?:all\s+)?select",
    r"'\s*or\s+'?1'?\s*=\s*'?1",
    r"\bor\s+1\s*=\s*1\b",
    r"\bsleep\s*\(\s*\d+\s*\)",
    r"information_schema",
    r"<script\b",
    r"javascript:",
    r"\.\./\.\./",
    r"%2e%2e",
    r"/etc/passwd",
    r"php://",
    r"jndi:ldap",
    r";\s*(?:wget|curl|whoami|id|uname)\b",
    r"\|\s*(?:whoami|id|uname|nc)\b",
    r"\$\((?:id|whoami|uname|cat)\b",
    r"`(?:id|whoami|uname|cat)\b",
    r"\b(?:sqlmap|nikto|nmap|masscan|dirbuster|gobuster|acunetix|nessus|wpscan|hydra)\b",
]
_WEB_PATTERNS = [re.compile(pattern, re.IGNORECASE) for pattern in _WEB_SIGNATURES]


def dest_port_risk(port: int | None) -> float:
    if port is None:
        return 0.10
    return PORT_RISK.get(int(port), 0.45)


def suspicious_process_score(text: str | None) -> float:
    """Heuristic score (0, 0.5 or 1.0) for process / command abuse indicators."""

    if not text:
        return 0.0
    lowered = text.lower()
    if any(token in lowered for token in _STRONG_PROCESS_INDICATORS):
        return 1.0
    if any(token in lowered for token in _MEDIUM_PROCESS_INDICATORS):
        return 0.5
    return 0.0


def web_attack_score(text: str | None) -> float:
    """Score web request text for common attack signatures (0, 0.6 or 1.0)."""

    if not text:
        return 0.0
    decoded = unquote_plus(text)
    # Count each signature once, whether it appears raw or percent-encoded.
    hits = sum(
        1 for pattern in _WEB_PATTERNS if pattern.search(text) or pattern.search(decoded)
    )
    if hits == 0:
        return 0.0
    return 0.6 if hits == 1 else 1.0


def _action(event: dict[str, Any]) -> str:
    return str(event.get("action") or "").lower()


def _process_text(event: dict[str, Any]) -> str:
    process = str(event.get("process") or "")
    message = str(event.get("message") or "")
    return f"{process} {message}".strip()


def compute_features(events: list[dict[str, Any]]) -> list[dict[str, float]]:
    """Compute the feature vector for every event using a 5-minute rolling window per source IP.

    Returns a list aligned with the input order.
    """

    n = len(events)
    results: list[dict[str, float]] = [dict.fromkeys(FEATURE_NAMES, 0.0) for _ in range(n)]
    if n == 0:
        return results

    order = sorted(range(n), key=lambda idx: events[idx]["timestamp"])
    windows: dict[str, deque[tuple[datetime, dict[str, Any]]]] = {}

    for idx in order:
        event = events[idx]
        timestamp: datetime = event["timestamp"]
        source_ip = str(event.get("source_ip") or "")
        window = windows.setdefault(source_ip, deque())
        cutoff = timestamp - WINDOW
        while window and window[0][0] < cutoff:
            window.popleft()
        prior_failed = sum(1 for _, item in window if _action(item) in FAILED_ACTIONS)
        prior_window = list(window)
        window.append((timestamp, event))
        entries = prior_window + [(timestamp, event)]

        action = _action(event)
        failed = sum(1 for _, item in entries if _action(item) in FAILED_ACTIONS)
        succeeded = sum(1 for _, item in entries if _action(item) in SUCCESS_ACTIONS)
        auth_total = failed + succeeded

        ports = {item.get("dest_port") for _, item in entries if item.get("dest_port") is not None}
        destinations = {item.get("dest_ip") for _, item in entries if item.get("dest_ip")}
        users = {item.get("user") for _, item in entries if item.get("user")}
        dest_ip = event.get("dest_ip")
        dest_port = event.get("dest_port")
        connection_count = sum(
            1
            for _, item in entries
            if item.get("dest_ip") == dest_ip and item.get("dest_port") == dest_port
        )

        bytes_in = float(event.get("bytes_in") or 0.0)
        bytes_out = float(event.get("bytes_out") or 0.0)
        duration = float(event.get("duration_sec") or 0.0)
        process_text = _process_text(event)
        message = str(event.get("message") or "")
        process_name = str(event.get("process") or "").lower()

        privileged = 1.0 if (
            action in PRIVILEGED_ACTIONS
            or process_name in PRIVILEGED_PROCESSES
            or "sudo:" in message.lower()
        ) else 0.0

        hour = timestamp.hour
        features: dict[str, float] = {
            "failed_logins_5m": float(failed),
            "login_success_after_fail": 1.0 if (action in SUCCESS_ACTIONS and prior_failed >= 3) else 0.0,
            "distinct_dest_ports_5m": float(len(ports)),
            "distinct_destinations_5m": float(len(destinations)),
            "connection_count_5m": float(connection_count),
            "bytes_out_mb": round(bytes_out / 1_000_000.0, 4),
            "bytes_in_mb": round(bytes_in / 1_000_000.0, 4),
            "out_in_ratio": round(min(100.0, bytes_out / max(bytes_in, 10_000.0)), 3),
            "duration_sec": round(duration, 3),
            "dest_port_risk": dest_port_risk(dest_port),
            "privileged_action": privileged,
            "suspicious_process_score": suspicious_process_score(process_text),
            "web_attack_score": web_attack_score(message),
            "off_hours": 1.0 if (hour < 6 or hour >= 22) else 0.0,
            "external_source": 1.0 if is_external_ip(event.get("source_ip")) else 0.0,
            "auth_failure_ratio_5m": round(failed / auth_total, 3) if auth_total else 0.0,
            "unique_users_5m": float(len(users)),
        }
        results[idx] = features

    return results
