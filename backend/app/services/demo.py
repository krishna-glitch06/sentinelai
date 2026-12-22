"""Built-in demo scenarios (synthetic, safe data) and database seeding.

All addresses use RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24), RFC 1918 private ranges or reserved ``.example`` / ``.invalid``
domains. Hash indicators in the threat feed were generated from synthetic
strings; no live malicious infrastructure is referenced.

The scenarios are timestamped relative to the seeding time so the workspace
always shows fresh, correlated activity. Each scenario uses distinct entities
(hosts, accounts, IPs, domains) so the four batches never correlate with each
other.
"""

from __future__ import annotations

import csv
import io
import json
import random
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.utils import utcnow
from app.models import Alert, Event, Incident, Investigation, Report, ResearchRecord
from app.services.agent import run_investigation, top_incident
from app.services.ml.engine import DetectionEngine
from app.services.pipeline import process_content
from app.services.reports import generate_report


# ---------------------------------------------------------------------------
# Time helpers
# ---------------------------------------------------------------------------
def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _at(anchor: datetime, seconds: int) -> str:
    return _iso(anchor + timedelta(seconds=seconds))


# ---------------------------------------------------------------------------
# Scenario 1 — JSON Lines: web exploitation -> credential compromise -> privesc -> exfiltration
# ---------------------------------------------------------------------------
def _scenario_web_to_exfil(reference: datetime) -> dict[str, Any]:
    anchor = reference - timedelta(hours=3)
    attacker = "203.0.113.50"
    web_host = "web-01"
    web_ip = "10.10.1.20"
    records: list[dict[str, Any]] = [
        {
            "timestamp": _at(anchor, 15),
            "source_type": "web",
            "host": web_host,
            "source_ip": attacker,
            "dest_ip": web_ip,
            "dest_port": 443,
            "protocol": "https",
            "action": "web_request",
            "bytes_in": 48000,
            "bytes_out": 1300,
            "duration_sec": 0.42,
            "message": "GET /catalog.php?id=7%27%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1 500",
            "severity_hint": "warning",
        },
        {
            "timestamp": _at(anchor, 100),
            "source_type": "web",
            "host": web_host,
            "source_ip": attacker,
            "dest_ip": web_ip,
            "dest_port": 443,
            "protocol": "https",
            "action": "web_request",
            "bytes_in": 52000,
            "bytes_out": 1500,
            "duration_sec": 0.38,
            "message": "POST /admin/login.php HTTP/1.1 500 - username=admin' OR '1'='1' --&password=x",
            "severity_hint": "warning",
        },
    ]
    # Eight failed SSH logins spread over two minutes (6th failure crosses the brute-force threshold).
    for index, user in enumerate(["admin", "root", "deploy", "admin", "ubuntu", "deploy", "admin", "deploy"]):
        records.append(
            {
                "timestamp": _at(anchor, 180 + index * 20),
                "source_type": "auth",
                "host": web_host,
                "user": user,
                "source_ip": attacker,
                "dest_ip": web_ip,
                "dest_port": 22,
                "protocol": "ssh",
                "process": "sshd",
                "action": "failed_login",
                "message": f"Failed password for {user} from {attacker} port {50000 + index * 7} ssh2",
                "severity_hint": "warning",
            }
        )
    records.append(
        {
            "timestamp": _at(anchor, 370),
            "source_type": "auth",
            "host": web_host,
            "user": "deploy",
            "source_ip": attacker,
            "dest_ip": web_ip,
            "dest_port": 22,
            "protocol": "ssh",
            "process": "sshd",
            "action": "login_success",
            "message": f"Accepted password for deploy from {attacker} port 51234 ssh2",
        }
    )
    records.append(
        {
            "timestamp": _at(anchor, 480),
            "source_type": "auth",
            "host": web_host,
            "user": "deploy",
            "dest_ip": web_ip,
            "process": "sudo",
            "action": "privileged_command",
            "message": (
                "sudo: deploy : TTY=pts/0 ; PWD=/var/www/html ; USER=root ; "
                "COMMAND=/bin/bash -c 'chmod +x /tmp/.cache/kworker && /tmp/.cache/kworker --daemon'"
            ),
        }
    )
    records.append(
        {
            "timestamp": _at(anchor, 690),
            "source_type": "network",
            "host": web_host,
            "user": "deploy",
            "source_ip": web_ip,
            "dest_ip": "198.51.100.23",
            "dest_port": 443,
            "protocol": "https",
            "action": "flow",
            "bytes_out": 940_000_000,
            "bytes_in": 2_500_000,
            "duration_sec": 540,
            "message": "TLS upload to http://198.51.100.23/upload archive=db-dump.tar.gz (940 MB outbound)",
        }
    )
    content = "\n".join(json.dumps(record, separators=(",", ":")) for record in records)
    return {
        "id": "web-to-exfil",
        "title": "Web exploitation → credential compromise → data exfiltration",
        "subtitle": "JSON Lines · web, SSH and network-flow telemetry",
        "description": (
            "An external actor probes a public web application with SQL injection, brute-forces SSH until a "
            "service account logs in, escalates to root with sudo and uploads a 940 MB archive to a known "
            "exfiltration host."
        ),
        "format": "json",
        "source": "demo-web-to-exfil",
        "event_count_hint": f"{len(records)} structured events",
        "highlights": [
            "SQL injection against catalog.php and admin login",
            "SSH brute force followed by a successful login (valid accounts, T1078)",
            "Sudo command abuse on web-01",
            "940 MB upload to a threat-feed exfiltration destination",
        ],
        "content": content,
    }


# ---------------------------------------------------------------------------
# Scenario 2 — syslog: recon -> brute force -> privesc -> lateral movement
# ---------------------------------------------------------------------------
def _scenario_recon_to_lateral(reference: datetime) -> dict[str, Any]:
    anchor = reference - timedelta(hours=2)
    scanner = "192.0.2.77"
    db_host = "db-01"
    db_ip = "10.10.2.15"
    ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 445, 1433, 3306, 3389, 5432, 6379, 8080]
    lines: list[str] = []
    for index, port in enumerate(ports):
        lines.append(
            f"{_at(anchor, 5 + index * 5)} {db_host} kernel: [UFW BLOCK] IN=eth0 OUT= "
            f"MAC=00:16:3e:aa:bb:cc SRC={scanner} DST={db_ip} PROTO=TCP SPT={41000 + index} DPT={port} WINDOW=1024 SYN"
        )
    # Account names are deliberately distinct from every other scenario's accounts,
    # otherwise shared usernames (e.g. "admin") would correlate unrelated scenarios.
    users = ["postgres", "dba_ops", "backup_agent", "oracle", "replication", "sysdba", "pgadmin", "test"]
    for index, user in enumerate(users):
        lines.append(
            f"{_at(anchor, 420 + index * 15)} {db_host} sshd[2211]: Failed password for invalid user {user} "
            f"from {scanner} port {55100 + index * 3} ssh2"
        )
    lines.append(
        f"{_at(anchor, 570)} {db_host} sshd[2211]: Accepted publickey for svc_backup from {scanner} port 55901 ssh2"
    )
    lines.append(
        f"{_at(anchor, 660)} {db_host} sudo: svc_backup : TTY=pts/1 ; PWD=/home/svc_backup ; USER=root ; "
        "COMMAND=/bin/bash -c 'chmod +x /tmp/.x && /tmp/.x --escalate'"
    )
    lateral = [
        (840, "app-02", "40221"),
        (960, "app-03", "40222"),
        (1080, "db-02", "40223"),
        (1200, "file-01", "40224"),
    ]
    for seconds, host, port in lateral:
        lines.append(
            f"{_at(anchor, seconds)} {host} sshd[2901]: Accepted publickey for svc_backup from {db_ip} port {port} ssh2"
        )
    return {
        "id": "recon-to-lateral",
        "title": "Reconnaissance → brute force → privilege escalation → lateral movement",
        "subtitle": "Syslog · firewall, SSH and sudo logs",
        "description": (
            "A scanner sweeps 16 ports on the database server, pivots into an SSH password-guessing attack "
            "against a service account, escalates to root and reuses the stolen key to log in to four "
            "internal hosts."
        ),
        "format": "syslog",
        "source": "demo-recon-to-lateral",
        "event_count_hint": f"{len(lines)} syslog lines",
        "highlights": [
            "16-port reconnaissance sweep blocked by the host firewall",
            "Eight SSH failures against a service account, then a successful key login",
            "Sudo abuse on db-01",
            "One account authenticating to four hosts in eight minutes",
        ],
        "content": "\n".join(lines),
    }


# ---------------------------------------------------------------------------
# Scenario 3 — CSV flows: C2 beaconing -> data exfiltration (ML + threat intel)
# ---------------------------------------------------------------------------
_CSV_COLUMNS = [
    "timestamp",
    "source_ip",
    "dest_ip",
    "dest_port",
    "protocol",
    "action",
    "host",
    "user",
    "bytes_in",
    "bytes_out",
    "duration_sec",
    "message",
]


def _csv(rows: list[dict[str, Any]]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=_CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({key: row.get(key, "") for key in _CSV_COLUMNS})
    return buffer.getvalue().rstrip("\n")


def _scenario_beacon_to_exfil(reference: datetime) -> dict[str, Any]:
    anchor = reference - timedelta(hours=1)
    rng = random.Random(1337)
    rows: list[dict[str, Any]] = []
    for index in range(16):
        rows.append(
            {
                "timestamp": _at(anchor, 5 + index * 20),
                "source_ip": "10.10.3.44",
                "dest_ip": "203.0.113.99",
                "dest_port": 443,
                "protocol": "tcp",
                "action": "flow",
                "host": "ws-14",
                "user": "j.okafor",
                "bytes_in": rng.randint(20_000, 45_000),
                "bytes_out": rng.randint(28_000, 62_000),
                "duration_sec": round(rng.uniform(0.35, 1.4), 2),
                "message": f"HTTPS POST https://c2-sync.evil/api/v2/checkin id=ws-14-7f3a seq={index}",
            }
        )
    rows.append(
        {
            "timestamp": _at(anchor, 420),
            "source_ip": "10.10.3.44",
            "dest_ip": "203.0.113.200",
            "dest_port": 443,
            "protocol": "https",
            "action": "flow",
            "host": "ws-14",
            "user": "j.okafor",
            "bytes_in": 1_200_000,
            "bytes_out": 420_000_000,
            "duration_sec": 300,
            "message": "HTTPS POST https://exfil-drop.bad/upload bundle=finance-share.zip",
        }
    )
    return {
        "id": "beacon-to-exfil",
        "title": "C2 beaconing → data exfiltration",
        "subtitle": "CSV network flows · ML classifier + threat intelligence",
        "description": (
            "A finance workstation opens 16 regular HTTPS connections to a command-and-control endpoint in "
            "five minutes, then uploads a 420 MB archive to an exfiltration domain. Detected by the ML "
            "classifier, the anomaly-aware rules and threat-feed matching."
        ),
        "format": "csv",
        "source": "demo-beacon-to-exfil",
        "event_count_hint": f"{len(rows)} network flows",
        "highlights": [
            "16 periodic connections to one destination in a 5-minute window",
            "Threat-feed match on the C2 domain c2-sync.evil",
            "ML classifier flags C2 beaconing without any rule",
            "420 MB outbound upload to exfil-drop.bad",
        ],
        "content": _csv(rows),
    }


# ---------------------------------------------------------------------------
# Scenario 4 — CSV flows: benign baseline
# ---------------------------------------------------------------------------
def _scenario_benign(reference: datetime) -> dict[str, Any]:
    anchor = reference - timedelta(minutes=25)
    rng = random.Random(4242)
    rows: list[dict[str, Any]] = []

    def add(seconds: int, **values: Any) -> None:
        rows.append({"timestamp": _at(anchor, seconds), **values})

    # 1. Web browsing from two workstations via the SaaS portal.
    for index in range(10):
        add(
            4 + index * 72,
            source_ip="10.10.4.21",
            dest_ip="198.51.100.44",
            dest_port=443,
            protocol="https",
            action="flow",
            host="ws-21",
            user="amara.okafor",
            bytes_in=rng.randint(1_500_000, 9_000_000),
            bytes_out=rng.randint(120_000, 900_000),
            duration_sec=round(rng.uniform(8, 60), 2),
            message="HTTPS GET https://portal.contoso.example/dashboard",
        )
    for index in range(8):
        add(
            20 + index * 90,
            source_ip="10.10.4.22",
            dest_ip="198.51.100.44",
            dest_port=443,
            protocol="https",
            action="flow",
            host="ws-22",
            user="liam.chen",
            bytes_in=rng.randint(900_000, 6_500_000),
            bytes_out=rng.randint(90_000, 700_000),
            duration_sec=round(rng.uniform(6, 50), 2),
            message="HTTPS GET https://portal.contoso.example/tickets",
        )
    # 2. File-share reads on the internal file server.
    for index in range(6):
        add(
            40 + index * 110,
            source_ip=["10.10.4.21", "10.10.4.22"][index % 2],
            dest_ip="10.10.4.10",
            dest_port=445,
            protocol="smb",
            action="flow",
            host=["ws-21", "ws-22"][index % 2],
            user=["amara.okafor", "liam.chen"][index % 2],
            bytes_in=rng.randint(2_000_000, 12_000_000),
            bytes_out=rng.randint(200_000, 800_000),
            duration_sec=round(rng.uniform(5, 30), 2),
            message="SMB read \\\\file-01\\dept-share\\report.pdf",
        )
    # 3. Software update checks.
    for index in range(4):
        add(
            55 + index * 180,
            source_ip=["10.10.4.21", "10.10.4.22"][index % 2],
            dest_ip="203.0.113.10",
            dest_port=443,
            protocol="https",
            action="flow",
            host=["ws-21", "ws-22"][index % 2],
            user=["amara.okafor", "liam.chen"][index % 2],
            bytes_in=rng.randint(4_000_000, 18_000_000),
            bytes_out=rng.randint(40_000, 90_000),
            duration_sec=round(rng.uniform(20, 90), 2),
            message="HTTPS GET https://updates.vendor.example/check",
        )
    # 4. Scheduled administrator SSH session to one host (never three hosts -> no lateral movement).
    for index in range(3):
        add(
            120 + index * 240,
            source_ip="10.10.4.5",
            dest_ip="10.10.4.35",
            dest_port=22,
            protocol="ssh",
            action="login_success",
            host="jump-01",
            user="it.admin",
            bytes_in=20_000,
            bytes_out=15_000,
            duration_sec=round(rng.uniform(60, 180), 2),
            message="Accepted publickey for it.admin from 10.10.4.5 port 51022 ssh2",
        )
    rows.sort(key=lambda row: row["timestamp"])
    return {
        "id": "benign-baseline",
        "title": "Benign business activity baseline",
        "subtitle": "CSV network flows · should produce zero alerts",
        "description": (
            "Normal weekday activity: SaaS browsing, SMB file reads, software update checks and one "
            "administrator SSH session. Useful as a negative control for false-positive testing."
        ),
        "format": "csv",
        "source": "demo-benign-baseline",
        "event_count_hint": f"{len(rows)} network flows",
        "highlights": [
            "Ordinary HTTPS browsing and update traffic",
            "Internal SMB file reads",
            "Single administrator SSH session to one host",
            "Expected outcome: no alerts, no incidents",
        ],
        "content": _csv(rows),
    }


_ALL_BUILDERS = (
    _scenario_web_to_exfil,
    _scenario_recon_to_lateral,
    _scenario_beacon_to_exfil,
    _scenario_benign,
)


def build_samples(reference: datetime | None = None) -> list[dict[str, Any]]:
    """Return metadata + content for every built-in sample scenario."""

    reference = reference or utcnow()
    return [builder(reference) for builder in _ALL_BUILDERS]


def get_sample(sample_id: str, reference: datetime | None = None) -> dict[str, Any] | None:
    for sample in build_samples(reference):
        if sample["id"] == sample_id:
            return sample
    return None


# ---------------------------------------------------------------------------
# Seeding
# ---------------------------------------------------------------------------
def is_seeded(db: Session) -> bool:
    return int(db.scalar(select(func.count()).select_from(Event)) or 0) > 0


def reset_workspace(db: Session) -> None:
    """Delete all events, alerts, incidents, investigations, reports and research history."""

    for model in (Report, Investigation, Alert, Incident, Event, ResearchRecord):
        db.execute(delete(model))
    db.commit()


def run_auto_investigation(db: Session, settings: Settings, *, use_llm: bool = True) -> dict[str, Any] | None:
    """Investigate and report on the highest-priority incident if it has no investigation yet."""

    incident = top_incident(db)
    if incident is None:
        return None
    existing = db.scalar(
        select(Investigation).where(Investigation.incident_id == incident.id).order_by(Investigation.created_at.desc())
    )
    if existing is not None:
        return None
    investigation = run_investigation(db, settings, incident, use_llm=use_llm)
    report = generate_report(db, settings, incident, use_llm=use_llm, investigation=investigation)
    return {
        "incident_id": incident.id,
        "investigation_id": investigation.id,
        "report_id": report.id,
    }


def seed_demo(
    db: Session,
    settings: Settings,
    *,
    engine: DetectionEngine | None = None,
    reference: datetime | None = None,
    force: bool = False,
    auto_investigate: bool | None = None,
) -> dict[str, Any]:
    """Seed demo scenarios into an empty workspace and auto-investigate the top incident.

    When ``force`` is true the existing workspace is cleared first. When the
    workspace already has events and ``force`` is false the call is a no-op.
    """

    if not force and is_seeded(db):
        return {"seeded": False, "reason": "workspace already contains events", "samples": []}
    if force:
        reset_workspace(db)

    reference = reference or utcnow()
    should_investigate = settings.auto_investigate if auto_investigate is None else auto_investigate
    results: list[dict[str, Any]] = []
    for sample in build_samples(reference):
        result = process_content(
            db,
            settings,
            content=sample["content"],
            fmt=sample["format"],
            source=sample["source"],
            engine=engine,
        )
        results.append(
            {
                "id": sample["id"],
                "title": sample["title"],
                "format": result["format"],
                "batch_id": result["batch_id"],
                "incident_ids": list(result["incident_ids"]),
                "stats": dict(result["stats"]),
            }
        )

    follow_up: dict[str, Any] | None = None
    if should_investigate:
        follow_up = run_auto_investigation(db, settings, use_llm=True)
    return {
        "seeded": True,
        "seeded_at": _iso(utcnow()),
        "samples": results,
        "auto_investigation": follow_up,
    }


def snapshot_alert_summary(db: Session, settings: Settings) -> dict[str, int]:
    """Small helper used by tests/CLI to recount current workspace totals."""

    return {
        "events": int(db.scalar(select(func.count()).select_from(Event)) or 0),
        "alerts": int(db.scalar(select(func.count()).select_from(Alert)) or 0),
        "incidents": int(db.scalar(select(func.count()).select_from(Incident)) or 0),
        "investigations": int(db.scalar(select(func.count()).select_from(Investigation)) or 0),
        "reports": int(db.scalar(select(func.count()).select_from(Report)) or 0),
    }


__all__ = [
    "build_samples",
    "get_sample",
    "is_seeded",
    "reset_workspace",
    "run_auto_investigation",
    "seed_demo",
    "snapshot_alert_summary",
]
