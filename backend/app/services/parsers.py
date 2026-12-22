"""Log and network-flow parsers.

Supported inputs
----------------
* syslog / auth.log style lines (classic ``Mon DD HH:MM:SS`` or ISO timestamps)
* JSON Lines (one JSON object per line, flexible field aliases)
* CSV network flows / structured logs
* Zeek ``conn.log`` tab-separated logs (``#fields`` header)

All parsers return normalized event dictionaries ready for feature extraction.
No third-party parsers are required; malformed lines are skipped and counted.
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from app.core.text import is_ip

# ---------------------------------------------------------------------------
# Timestamp helpers
# ---------------------------------------------------------------------------
_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
_SYSLOG_CLASSIC_TS = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
_ISO_TS = r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"

_SYSLOG_RE = re.compile(
    rf"^(?P<ts>{_ISO_TS}|{_SYSLOG_CLASSIC_TS})\s+(?P<host>\S+)\s+(?P<process>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)


def parse_timestamp(value: Any, reference: datetime | None = None) -> datetime:
    """Parse many common timestamp shapes into a naive UTC datetime."""

    fallback = reference or datetime.now(UTC).replace(tzinfo=None)
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            return value.astimezone(UTC).replace(tzinfo=None)
        return value
    if value is None:
        return fallback
    if isinstance(value, (int, float)):
        seconds = float(value)
        if seconds > 1e12:  # milliseconds
            seconds /= 1000.0
        try:
            return datetime.fromtimestamp(seconds, tz=UTC).replace(tzinfo=None)
        except (OverflowError, OSError, ValueError):
            return fallback

    text = str(value).strip()
    if not text:
        return fallback
    if re.fullmatch(r"\d{9,16}(?:\.\d+)?", text):
        return parse_timestamp(float(text), fallback)
    try:
        normalized = text.replace("Z", "+00:00").replace("z", "+00:00")
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(UTC).replace(tzinfo=None)
        return parsed
    except ValueError:
        pass

    classic = re.match(r"^(?P<mon>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})$", text)
    if classic:
        month = _MONTHS.get(classic.group("mon").lower())
        if month:
            hour, minute, second = (int(part) for part in classic.group("time").split(":"))
            year = fallback.year
            try:
                candidate = datetime(year, month, int(classic.group("day")), hour, minute, second)
                # Syslog has no year: if the date lands in the future by more than a day, it is last year.
                if candidate > fallback + timedelta(days=1):
                    candidate = candidate.replace(year=year - 1)
                return candidate
            except ValueError:
                return fallback

    for fmt in ("%Y/%m/%d %H:%M:%S", "%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%d", "%d-%m-%Y %H:%M:%S"):
        try:
            parsed = datetime.strptime(text, fmt)
            if parsed.tzinfo is not None:
                parsed = parsed.astimezone(UTC).replace(tzinfo=None)
            return parsed
        except ValueError:
            continue
    return fallback


def _to_float(value: Any, default: float = 0.0) -> float:
    if value is None or value == "":
        return default
    try:
        return float(str(value).replace(",", "").strip())
    except (TypeError, ValueError):
        return default


def _to_int(value: Any, default: int | None = None) -> int | None:
    if value is None or value == "":
        return default
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return default


def _blank_event(reference: datetime) -> dict[str, Any]:
    return {
        "timestamp": reference,
        "source_type": "generic",
        "host": None,
        "user": None,
        "source_ip": None,
        "dest_ip": None,
        "dest_port": None,
        "protocol": None,
        "process": None,
        "action": None,
        "bytes_in": 0.0,
        "bytes_out": 0.0,
        "duration_sec": 0.0,
        "message": "",
        "raw": "",
        "severity_hint": None,
    }


def _clean_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _normalize_action(value: Any) -> str | None:
    text = _clean_str(value)
    if not text:
        return None
    return re.sub(r"[\s\-]+", "_", text.lower())


# ---------------------------------------------------------------------------
# Message enrichment (field extraction + action inference)
# ---------------------------------------------------------------------------
_FAILED_SSH_RE = re.compile(
    r"failed\s+(?:password|publickey|keyboard-interactive/pam|none)\s+for\s+(?:invalid\s+user\s+)?(?P<user>[^\s]+)\s+from\s+(?P<ip>[\da-fA-F:.]+)(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_INVALID_USER_RE = re.compile(r"invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<ip>[\da-fA-F:.]+)", re.IGNORECASE)
_ACCEPTED_RE = re.compile(
    r"accepted\s+(?:password|publickey|keyboard-interactive/pam)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>[\da-fA-F:.]+)(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_SUDO_RE = re.compile(
    r"sudo(?:\[\d+\])?:\s+(?P<user>\S+)\s*:\s*.*?(?:USER=(?P<target>\S+))?.*?COMMAND=(?P<cmd>.+)$",
    re.IGNORECASE,
)
_FIREWALL_RE = re.compile(
    r"SRC=(?P<src>[\da-fA-F:.]+)\s+DST=(?P<dst>[\da-fA-F:.]+)(?P<rest>.*)",
    re.IGNORECASE,
)


def _enrich_from_message(event: dict[str, Any], *, only_missing: bool = False) -> None:
    """Infer structured fields from a raw message. Mutates ``event``."""

    message = event.get("message") or ""
    lower = message.lower()
    process = (event.get("process") or "").lower()

    def set_if_missing(key: str, value: Any) -> None:
        if value in (None, ""):
            return
        if not only_missing or event.get(key) in (None, "", 0):
            event[key] = value

    def set_action(value: str) -> None:
        if not only_missing or not event.get("action"):
            event["action"] = value

    # --- SSH / authentication ---
    failed = _FAILED_SSH_RE.search(message)
    invalid = _INVALID_USER_RE.search(message)
    accepted = _ACCEPTED_RE.search(message)
    if failed or invalid:
        match = failed or invalid
        assert match is not None
        set_action("failed_login")
        set_if_missing("user", match.group("user"))
        set_if_missing("source_ip", match.group("ip"))
        set_if_missing("dest_port", 22)
        set_if_missing("protocol", "ssh")
        if not event.get("process") or only_missing:
            set_if_missing("process", "sshd")
    elif accepted:
        set_action("login_success")
        set_if_missing("user", accepted.group("user"))
        set_if_missing("source_ip", accepted.group("ip"))
        set_if_missing("dest_port", 22)
        set_if_missing("protocol", "ssh")
        if not event.get("process") or only_missing:
            set_if_missing("process", "sshd")
    elif "authentication failure" in lower or "failed password" in lower or "login failed" in lower:
        set_action("failed_login")

    # ``sudo`` lines normally carry the "sudo:" prefix in the process column, so search
    # the reconstructed "process: message" form as well as the bare message.
    sudo_source = message if "sudo:" in lower or "sudo[" in lower else f"{process}: {message}"
    sudo = _SUDO_RE.search(sudo_source)
    if sudo and ("sudo" in process or "sudo" in lower or "command=" in lower):
        set_action("privileged_command")
        set_if_missing("user", sudo.group("user"))
        set_if_missing("process", "sudo")
        # Keep the raw message as the canonical command evidence.

    firewall = _FIREWALL_RE.search(message)
    if firewall:
        rest = firewall.group("rest")
        proto = re.search(r"PROTO=(\S+)", rest)
        dpt = re.search(r"DPT=(\d+)", rest)
        set_if_missing("source_ip", firewall.group("src"))
        set_if_missing("dest_ip", firewall.group("dst"))
        set_if_missing("dest_port", int(dpt.group(1)) if dpt else None)
        set_if_missing("protocol", proto.group(1).lower() if proto else None)
        if not only_missing or not event.get("action"):
            set_action("connection_blocked")
        set_if_missing("source_type", "firewall")


# ---------------------------------------------------------------------------
# Format parsers
# ---------------------------------------------------------------------------
def parse_syslog(content: str, reference: datetime) -> tuple[list[dict[str, Any]], int]:
    events: list[dict[str, Any]] = []
    skipped = 0
    for line in content.splitlines():
        raw = line.rstrip("\r")
        if not raw.strip():
            continue
        match = _SYSLOG_RE.match(raw.strip())
        if not match:
            skipped += 1
            continue
        ts_raw = match.group("ts")
        ts = parse_timestamp(ts_raw, reference)
        message = match.group("message")
        process = match.group("process")
        event = _blank_event(reference)
        event.update(
            {
                "timestamp": ts,
                "source_type": "syslog",
                "host": match.group("host"),
                "process": process,
                "message": message,
                "raw": raw,
            }
        )
        _enrich_from_message(event)
        action = event.get("action")
        if action in {"failed_login", "login_success", "privileged_command", "auth_failure"}:
            event["source_type"] = "auth"
        elif action == "connection_blocked" or "UFW" in message or "IPTABLES" in message:
            event["source_type"] = "firewall"
        elif process.lower() in {"cron", "crond"}:
            event["source_type"] = "syslog"
        elif event["source_type"] == "syslog" and process.lower() in {"sshd", "sudo", "su", "login"}:
            event["source_type"] = "auth"
        events.append(event)
    return events, skipped


_JSON_ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": ("timestamp", "@timestamp", "time", "ts", "datetime", "event_time", "created_at"),
    "source_type": ("source_type", "log_type", "type", "event_source", "dataset"),
    "host": ("host", "hostname", "computer", "device", "host_name"),
    "user": ("user", "username", "account", "user_name", "principal"),
    "source_ip": ("source_ip", "src_ip", "src", "source", "client_ip", "remote_ip", "src_addr"),
    "dest_ip": ("dest_ip", "destination_ip", "dst_ip", "dst", "dest", "destination", "server_ip", "dest_addr"),
    "dest_port": ("dest_port", "destination_port", "dst_port", "dport", "port"),
    "protocol": ("protocol", "proto", "transport"),
    "process": ("process", "process_name", "program", "exe", "image", "command"),
    "action": ("action", "event_type", "event_action", "outcome", "activity"),
    "bytes_in": ("bytes_in", "received_bytes", "resp_bytes", "in_bytes", "bytes_received"),
    "bytes_out": ("bytes_out", "sent_bytes", "orig_bytes", "out_bytes", "bytes_sent"),
    "duration_sec": ("duration_sec", "duration", "elapsed", "elapsed_sec"),
    "message": ("message", "msg", "description", "detail", "payload", "url", "request", "query"),
    "severity_hint": ("severity", "severity_hint", "level", "priority"),
}


def _pick(data: dict[str, Any], aliases: tuple[str, ...]) -> Any:
    lowered = {str(key).lower(): value for key, value in data.items()}
    for alias in aliases:
        if alias in lowered and lowered[alias] not in (None, ""):
            return lowered[alias]
    return None


def _event_from_mapping(data: dict[str, Any], raw: str, reference: datetime) -> dict[str, Any]:
    event = _blank_event(reference)
    event["timestamp"] = parse_timestamp(_pick(data, _JSON_ALIASES["timestamp"]), reference)
    event["source_type"] = _clean_str(_pick(data, _JSON_ALIASES["source_type"])) or "json"
    event["host"] = _clean_str(_pick(data, _JSON_ALIASES["host"]))
    event["user"] = _clean_str(_pick(data, _JSON_ALIASES["user"]))
    event["source_ip"] = _clean_str(_pick(data, _JSON_ALIASES["source_ip"]))
    event["dest_ip"] = _clean_str(_pick(data, _JSON_ALIASES["dest_ip"]))
    event["dest_port"] = _to_int(_pick(data, _JSON_ALIASES["dest_port"]))
    event["protocol"] = _clean_str(_pick(data, _JSON_ALIASES["protocol"]))
    event["process"] = _clean_str(_pick(data, _JSON_ALIASES["process"]))
    event["action"] = _normalize_action(_pick(data, _JSON_ALIASES["action"]))
    event["bytes_in"] = _to_float(_pick(data, _JSON_ALIASES["bytes_in"]))
    event["bytes_out"] = _to_float(_pick(data, _JSON_ALIASES["bytes_out"]))
    event["duration_sec"] = _to_float(_pick(data, _JSON_ALIASES["duration_sec"]))
    message = _clean_str(_pick(data, _JSON_ALIASES["message"])) or ""
    event["severity_hint"] = _clean_str(_pick(data, _JSON_ALIASES["severity_hint"]))
    event["raw"] = raw
    event["message"] = message
    if event["dest_ip"] and not is_ip(event["dest_ip"]):
        event["dest_ip"] = None
    if event["source_ip"] and not is_ip(event["source_ip"]):
        event["source_ip"] = None

    # Fill missing fields from message patterns; also helps if action was omitted.
    _enrich_from_message(event, only_missing=True)
    if not event["message"]:
        parts = [event["action"] or "event"]
        if event["source_ip"]:
            parts.append(f"from {event['source_ip']}")
        if event["dest_ip"]:
            dest = event["dest_ip"] + (f":{event['dest_port']}" if event["dest_port"] else "")
            parts.append(f"to {dest}")
        event["message"] = " ".join(parts)
    return event


def parse_json_lines(content: str, reference: datetime) -> tuple[list[dict[str, Any]], int]:
    events: list[dict[str, Any]] = []
    skipped = 0
    for line in content.splitlines():
        raw = line.rstrip("\r")
        if not raw.strip():
            continue
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            skipped += 1
            continue
        if not isinstance(data, dict):
            skipped += 1
            continue
        events.append(_event_from_mapping(data, raw, reference))
    return events, skipped


def _header_looks_csv(header_line: str) -> bool:
    if "," not in header_line:
        return False
    columns = {column.strip().strip('"').lower() for column in header_line.split(",")}
    known = {
        "timestamp", "ts", "time", "@timestamp", "src_ip", "source_ip", "src", "dest_ip", "dst_ip",
        "dest", "dst", "user", "username", "action", "host", "hostname", "message", "msg",
    }
    return bool(columns & known)


def parse_csv(content: str, reference: datetime) -> tuple[list[dict[str, Any]], int]:
    events: list[dict[str, Any]] = []
    skipped = 0
    lines = [line for line in content.splitlines() if line.strip()]
    if not lines:
        return events, skipped
    reader = csv.reader(io.StringIO("\n".join(lines)))
    try:
        headers = next(reader)
    except StopIteration:
        return events, skipped
    headers = [header.strip().lstrip("\ufeff") for header in headers]
    for row in reader:
        if not row or not any(cell.strip() for cell in row):
            continue
        if len(row) < len(headers):
            row = row + [""] * (len(headers) - len(row))
        data = dict(zip(headers, row, strict=False))
        raw = ",".join(row)
        try:
            event = _event_from_mapping(data, raw, reference)
        except Exception:  # pragma: no cover - defensive against odd CSV shapes
            skipped += 1
            continue
        if not event.get("source_type") or event["source_type"] == "json":
            event["source_type"] = "network"
        if not event.get("action"):
            event["action"] = "flow"
        if not event.get("message"):
            event["message"] = f"{event.get('action')} flow"
        events.append(event)
    return events, skipped


_ZEEK_TSV_FIELDS = {
    "ts": "timestamp",
    "id.orig_h": "source_ip",
    "id.resp_h": "dest_ip",
    "id.resp_p": "dest_port",
    "proto": "protocol",
    "orig_bytes": "bytes_out",
    "resp_bytes": "bytes_in",
    "duration": "duration_sec",
}


def parse_zeek(content: str, reference: datetime) -> tuple[list[dict[str, Any]], int]:
    events: list[dict[str, Any]] = []
    skipped = 0
    fields: list[str] | None = None
    separator = "\t"
    for line in content.splitlines():
        if not line:
            continue
        if line.startswith("#separator"):
            match = re.search(r"\\x([0-9a-fA-F]{2})", line)
            if match:
                separator = chr(int(match.group(1), 16))
            continue
        if line.startswith("#fields"):
            fields = line.split(separator, 1)[1].strip().split(separator)
            continue
        if line.startswith("#"):
            continue
        if fields is None:
            skipped += 1
            continue
        values = line.split(separator)
        if len(values) != len(fields):
            skipped += 1
            continue
        record = dict(zip(fields, values, strict=False))
        mapped = {_ZEEK_TSV_FIELDS.get(key, key): value for key, value in record.items()}
        event = _blank_event(reference)
        event["timestamp"] = parse_timestamp(mapped.get("timestamp"), reference)
        event["source_type"] = "zeek"
        event["source_ip"] = _clean_str(mapped.get("source_ip"))
        event["dest_ip"] = _clean_str(mapped.get("dest_ip"))
        event["dest_port"] = _to_int(mapped.get("dest_port"))
        event["protocol"] = _clean_str(mapped.get("protocol"))
        event["bytes_out"] = _to_float(mapped.get("bytes_out"))
        event["bytes_in"] = _to_float(mapped.get("bytes_in"))
        event["duration_sec"] = _to_float(mapped.get("duration_sec"))
        state = (mapped.get("conn_state") or "").upper()
        event["action"] = "connection_blocked" if state in {"S0", "REJ", "RSTO"} else "flow"
        event["host"] = _clean_str(mapped.get("host"))
        event["message"] = (
            f"Zeek connection {event['source_ip'] or '?'}:{mapped.get('id.orig_p', '?')} → "
            f"{event['dest_ip'] or '?'}:{event['dest_port'] or '?'} ({event['protocol'] or '?'}, state {state or '?'})"
        )
        event["raw"] = line
        events.append(event)
    return events, skipped


# ---------------------------------------------------------------------------
# Auto detection & entrypoint
# ---------------------------------------------------------------------------
def detect_format(content: str) -> str:
    lines = [line.strip() for line in content.splitlines() if line.strip()]
    if not lines:
        return "syslog"
    head = lines[0].lstrip("\ufeff")
    if head.startswith("#separator") or head.startswith("#fields") or any(
        line.startswith("#fields") for line in lines[:10]
    ):
        return "zeek"
    if head.startswith("{"):
        return "json"
    if _header_looks_csv(head):
        return "csv"
    if _SYSLOG_RE.match(head):
        return "syslog"
    # A JSON array is not streamed, but if most non-empty lines are JSON objects treat as JSON.
    json_like = sum(1 for line in lines[:10] if line.startswith("{"))
    if json_like >= max(1, len(lines[:10]) // 2):
        return "json"
    return "syslog"


def parse_events(
    content: str,
    fmt: str = "auto",
    reference: datetime | None = None,
) -> dict[str, Any]:
    """Parse raw content into normalized events.

    Returns ``{"events", "format", "lines_received", "lines_skipped"}``.
    """

    reference = reference or datetime.now(UTC).replace(tzinfo=None)
    content = (content or "").lstrip("\ufeff")
    lines_received = sum(1 for line in content.splitlines() if line.strip())
    resolved = detect_format(content) if fmt in ("auto", None) else fmt.lower()
    if resolved == "json":
        events, skipped = parse_json_lines(content, reference)
    elif resolved == "csv":
        events, skipped = parse_csv(content, reference)
    elif resolved == "zeek":
        events, skipped = parse_zeek(content, reference)
    elif resolved == "syslog":
        events, skipped = parse_syslog(content, reference)
    else:
        raise ValueError(f"Unsupported log format: {resolved}")

    # Stable chronological order keeps windowed features deterministic.
    events.sort(key=lambda event: event["timestamp"])
    return {
        "events": events,
        "format": resolved,
        "lines_received": lines_received,
        "lines_skipped": skipped,
    }
