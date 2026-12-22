"""Synthetic demo scenarios and workspace seeding tests."""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.utils import utcnow
from app.models import Alert, Event, Incident, Investigation, Report, ResearchRecord
from app.services.demo import (
    build_samples,
    get_sample,
    is_seeded,
    reset_workspace,
    run_auto_investigation,
    seed_demo,
    snapshot_alert_summary,
)
from app.services.ml.engine import DetectionEngine
from app.services.pipeline import process_content
from app.services.threat_intel import seed_threat_feed

REFERENCE = datetime(2026, 3, 16, 12, 0, 0)
SAMPLE_IDS = ["web-to-exfil", "recon-to-lateral", "beacon-to-exfil", "benign-baseline"]
SAMPLE_FORMATS = {
    "web-to-exfil": ("json", 13),
    "recon-to-lateral": ("syslog", 30),
    "beacon-to-exfil": ("csv", 17),
    "benign-baseline": ("csv", 31),
}
EXPECTED_RESULTS = {
    "web-to-exfil": (13, 7, {"web_attack": 2, "brute_force": 3, "privilege_escalation": 1, "data_exfiltration": 1}),
    "recon-to-lateral": (
        30,
        8,
        {"port_scan": 3, "brute_force": 3, "privilege_escalation": 1, "lateral_movement": 1},
    ),
    "beacon-to-exfil": (17, 3, {"malware_beacon": 2, "data_exfiltration": 1}),
    "benign-baseline": (31, 0, {}),
}

IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def _count(db: Session, model: type) -> int:
    return int(db.scalar(select(func.count()).select_from(model)) or 0)


def _persisted_totals(db: Session) -> dict[str, int]:
    return {
        "events": _count(db, Event),
        "alerts": _count(db, Alert),
        "incidents": _count(db, Incident),
        "investigations": _count(db, Investigation),
        "reports": _count(db, Report),
    }


# ---------------------------------------------------------------------------
# Sample builders (pure functions, no database)
# ---------------------------------------------------------------------------
def test_build_samples_returns_four_stable_scenarios() -> None:
    samples = build_samples(REFERENCE)
    assert [sample["id"] for sample in samples] == SAMPLE_IDS
    assert len({sample["source"] for sample in samples}) == 4
    assert len({sample["title"] for sample in samples}) == 4

    for sample in samples:
        expected_format, expected_events = SAMPLE_FORMATS[sample["id"]]
        assert sample["format"] == expected_format
        assert sample["title"] and sample["subtitle"] and sample["description"]
        assert sample["highlights"]
        assert sample["event_count_hint"].startswith(str(expected_events))
        assert str(expected_events) in sample["event_count_hint"]
        assert sample["content"].strip()
        # The content is a serialized text payload, ready for POST /ingest.
        assert isinstance(sample["content"], str)


def test_build_samples_is_deterministic_for_a_fixed_reference() -> None:
    first = build_samples(REFERENCE)
    second = build_samples(REFERENCE)
    assert first == second

    other = build_samples(REFERENCE + timedelta(hours=1))
    assert [item["content"] for item in other] != [item["content"] for item in first]
    # Only timestamps shift; identifiers stay identical.
    assert [item["id"] for item in other] == [item["id"] for item in first]


def test_build_samples_defaults_to_current_time() -> None:
    before = utcnow()
    samples = build_samples()
    after = utcnow()

    # JSON scenario timestamps are anchored three hours before the reference.
    records = [json.loads(line) for line in samples[0]["content"].splitlines()]
    first_ts = datetime.strptime(records[0]["timestamp"], "%Y-%m-%dT%H:%M:%SZ")
    last_ts = datetime.strptime(records[-1]["timestamp"], "%Y-%m-%dT%H:%M:%SZ")
    # First record is at anchor+15s, last at anchor+690s, where anchor = reference - 3h.
    # Timestamps are serialized to whole seconds, so allow one second of truncation.
    assert before - timedelta(hours=3) + timedelta(seconds=14) <= first_ts <= after - timedelta(hours=3) + timedelta(seconds=15)
    assert before - timedelta(hours=3) + timedelta(seconds=689) <= last_ts <= after - timedelta(hours=3) + timedelta(seconds=690)


def test_get_sample_looks_up_by_id_and_returns_none_when_unknown() -> None:
    web = get_sample("web-to-exfil", REFERENCE)
    assert web is not None
    assert web["id"] == "web-to-exfil"
    assert web["format"] == "json"
    assert get_sample("no-such-sample", REFERENCE) is None


def test_web_scenario_content_parses_as_thirteen_json_lines() -> None:
    web = get_sample("web-to-exfil", REFERENCE)
    assert web is not None
    lines = web["content"].splitlines()
    assert len(lines) == 13
    records = [json.loads(line) for line in lines]
    timestamps = [datetime.strptime(record["timestamp"], "%Y-%m-%dT%H:%M:%SZ") for record in records]
    assert timestamps == sorted(timestamps)
    # Anchored three hours before the reference; spans about 11.5 minutes.
    assert timestamps[0] == REFERENCE - timedelta(hours=3) + timedelta(seconds=15)
    assert timedelta(minutes=10) < timestamps[-1] - timestamps[0] < timedelta(minutes=13)
    assert sum(1 for record in records if record["action"] == "failed_login") == 8
    assert records[-1]["bytes_out"] == 940_000_000


def test_benign_scenario_content_is_sorted_and_looks_routine() -> None:
    benign = get_sample("benign-baseline", REFERENCE)
    assert benign is not None
    lines = benign["content"].splitlines()
    assert len(lines) == 32  # header + 31 flows
    timestamps = [line.split(",", 1)[0] for line in lines[1:]]
    assert timestamps == sorted(timestamps)
    assert all("HTTP" in line or "SMB" in line or "Accepted publickey" in line for line in lines[1:])
    assert "Failed password" not in benign["content"]
    assert "evil" not in benign["content"]


def test_demo_content_only_references_synthetic_ip_ranges() -> None:
    """Every IPv4 literal in demo data is private, loopback, or RFC 5737 documentation."""

    documentation = [
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
    ]
    for sample in build_samples(REFERENCE):
        addresses = set(IPV4_RE.findall(sample["content"]))
        assert addresses, sample["id"]
        for value in addresses:
            parsed = ipaddress.ip_address(value)
            assert parsed.is_private or any(parsed in network for network in documentation), (sample["id"], value)


def test_scenarios_use_distinct_attacker_identities() -> None:
    web = get_sample("web-to-exfil", REFERENCE)
    recon = get_sample("recon-to-lateral", REFERENCE)
    beacon = get_sample("beacon-to-exfil", REFERENCE)
    assert web and recon and beacon
    # Distinct attacker infrastructure per scenario.
    assert "203.0.113.50" in web["content"]
    assert "192.0.2.77" in recon["content"]
    assert "203.0.113.99" in beacon["content"]
    # Distinct accounts for the account-driven scenarios.
    assert "for deploy from" in web["content"]
    assert "for svc_backup from" in recon["content"]
    assert "j.okafor" in beacon["content"]
    assert "j.okafor" not in web["content"] and "deploy" not in recon["content"]


# ---------------------------------------------------------------------------
# Seeding
# ---------------------------------------------------------------------------
def test_seed_demo_without_auto_investigation_populates_counts(
    db: Session, settings: Settings, engine: DetectionEngine
) -> None:
    result = seed_demo(db, settings, engine=engine, reference=REFERENCE, auto_investigate=False)

    assert result["seeded"] is True
    assert result["auto_investigation"] is None
    assert result["seeded_at"].endswith("Z")
    assert [sample["id"] for sample in result["samples"]] == SAMPLE_IDS

    for sample in result["samples"]:
        sample_id = sample["id"]
        expected_events, expected_alerts, expected_categories = EXPECTED_RESULTS[sample_id]
        expected_format, _ = SAMPLE_FORMATS[sample_id]
        stats = sample["stats"]
        assert sample["format"] == expected_format
        assert sample["title"] and sample["batch_id"].startswith("bat_")
        assert stats["events_parsed"] == expected_events
        assert stats["alerts_created"] == expected_alerts
        assert stats["by_category"] == expected_categories
        if sample_id == "benign-baseline":
            assert sample["incident_ids"] == []
            assert stats["incidents_created"] == 0
        else:
            assert len(sample["incident_ids"]) == 1
            assert stats["incidents_created"] == 1

    assert _persisted_totals(db) == {
        "events": 91,
        "alerts": 18,
        "incidents": 3,
        "investigations": 0,
        "reports": 0,
    }
    assert _count(db, Alert) == sum(EXPECTED_RESULTS[sample_id][1] for sample_id in SAMPLE_IDS) == 18
    # All incidents start open and no alert was auto-resolved.
    assert db.scalars(select(Incident.status).distinct()).all() == ["open"]
    assert db.scalars(select(Alert.status).distinct()).all() == ["open"]
    assert is_seeded(db) is True


def test_seed_demo_auto_investigates_top_incident_and_reports(
    db: Session, settings: Settings, engine: DetectionEngine
) -> None:
    result = seed_demo(db, settings, engine=engine, reference=REFERENCE, auto_investigate=True)

    follow_up = result["auto_investigation"]
    assert follow_up is not None
    assert set(follow_up) == {"incident_id", "investigation_id", "report_id"}
    assert follow_up["incident_id"].startswith("inc_")
    assert follow_up["investigation_id"].startswith("inv_")
    assert follow_up["report_id"].startswith("rep_")

    assert _persisted_totals(db) == {
        "events": 91,
        "alerts": 18,
        "incidents": 3,
        "investigations": 1,
        "reports": 1,
    }

    investigated = db.get(Incident, follow_up["incident_id"])
    assert investigated is not None
    assert investigated.status == "investigating"
    chain = [stage["category"] for stage in investigated.attack_chain]
    assert chain == ["port_scan", "brute_force", "privilege_escalation", "lateral_movement"]
    assert investigated.severity == "critical"

    others = db.scalars(select(Incident).where(Incident.id != investigated.id)).all()
    assert len(others) == 2
    assert all(incident.status == "open" for incident in others)

    investigation = db.get(Investigation, follow_up["investigation_id"])
    assert investigation is not None
    assert investigation.incident_id == investigated.id
    assert investigation.status == "completed"
    assert investigation.llm_used is False
    assert len(investigation.steps) == 7
    assert len(investigation.plan) == 7
    assert investigation.recommendations
    assert investigation.conclusion.startswith("**Verdict:** Critical severity")
    assert "### Open questions & uncertainty" in investigation.conclusion

    report = db.get(Report, follow_up["report_id"])
    assert report is not None
    assert report.incident_id == investigated.id
    assert report.format == "markdown"
    assert report.generated_by == "template"
    assert report.title == f"Incident Report — {investigated.title}"
    assert "**Autonomous investigation verdict:** Critical severity" in report.content
    assert "## 9. Autonomous Investigation" in report.content
    assert investigation.conclusion in report.content


def test_seed_demo_honours_settings_auto_investigate_without_explicit_override(
    db: Session, settings: Settings, engine: DetectionEngine
) -> None:
    configured = settings.model_copy(update={"auto_investigate": True})
    result = seed_demo(db, configured, engine=engine, reference=REFERENCE)

    assert result["seeded"] is True
    assert result["auto_investigation"] is not None
    assert _persisted_totals(db)["investigations"] == 1
    assert _persisted_totals(db)["reports"] == 1


def test_seed_demo_is_idempotent_without_force(
    db: Session, settings: Settings, engine: DetectionEngine
) -> None:
    seed_demo(db, settings, engine=engine, reference=REFERENCE, auto_investigate=True)
    before = _persisted_totals(db)
    incidents_before = sorted(db.scalars(select(Incident.id)).all())
    research_before = _count(db, ResearchRecord)
    # The autonomous investigation records its threat-research lookups.
    assert research_before >= 1

    second = seed_demo(db, settings, engine=engine, reference=REFERENCE, auto_investigate=True)
    assert second == {"seeded": False, "reason": "workspace already contains events", "samples": []}
    assert _persisted_totals(db) == before
    assert sorted(db.scalars(select(Incident.id)).all()) == incidents_before
    assert _count(db, ResearchRecord) == research_before


def test_seed_demo_with_force_resets_and_reseeds(
    db: Session, settings: Settings, engine: DetectionEngine
) -> None:
    seed_demo(db, settings, engine=engine, reference=REFERENCE, auto_investigate=True)
    old_batches = set(db.scalars(select(Event.batch_id).distinct()).all())
    old_incident_ids = set(db.scalars(select(Incident.id)).all())
    assert len(old_batches) == 4

    db.add(ResearchRecord(query="leftover", verdict="unknown", risk_score=15, result={}))
    db.commit()

    forced = seed_demo(
        db, settings, engine=engine, reference=REFERENCE + timedelta(days=1), force=True, auto_investigate=True
    )
    assert forced["seeded"] is True
    assert forced["auto_investigation"] is not None
    assert _persisted_totals(db) == {
        "events": 91,
        "alerts": 18,
        "incidents": 3,
        "investigations": 1,
        "reports": 1,
    }
    # The old autonomy artefacts were deleted, including research history and the leftover record.
    new_batches = set(db.scalars(select(Event.batch_id).distinct()).all())
    assert len(new_batches) == 4 and new_batches.isdisjoint(old_batches)
    new_incident_ids = set(db.scalars(select(Incident.id)).all())
    assert len(new_incident_ids) == 3 and new_incident_ids.isdisjoint(old_incident_ids)
    assert db.scalar(select(ResearchRecord).where(ResearchRecord.query == "leftover")) is None
    assert _count(db, ResearchRecord) >= 1
    assert is_seeded(db) is True


def test_seed_demo_into_empty_workspace_is_a_clean_start(
    db: Session, settings: Settings, engine: DetectionEngine
) -> None:
    empty = {"events": 0, "alerts": 0, "incidents": 0, "investigations": 0, "reports": 0}
    assert is_seeded(db) is False
    assert snapshot_alert_summary(db, settings) == empty

    seed_demo(db, settings, engine=engine, reference=REFERENCE, auto_investigate=False)
    summary = snapshot_alert_summary(db, settings)
    assert summary == {"events": 91, "alerts": 18, "incidents": 3, "investigations": 0, "reports": 0}
    assert summary == _persisted_totals(db)


def test_reset_workspace_clears_all_artifacts(
    db: Session, settings: Settings, engine: DetectionEngine
) -> None:
    seed_demo(db, settings, engine=engine, reference=REFERENCE, auto_investigate=True)
    seeded_research = _count(db, ResearchRecord)
    assert seeded_research >= 1
    db.add(ResearchRecord(query="203.0.113.45", verdict="malicious", risk_score=88, result={}))
    db.commit()
    assert _count(db, ResearchRecord) == seeded_research + 1

    reset_workspace(db)
    assert _persisted_totals(db) == {
        "events": 0,
        "alerts": 0,
        "incidents": 0,
        "investigations": 0,
        "reports": 0,
    }
    assert _count(db, ResearchRecord) == 0
    assert is_seeded(db) is False
    # The threat-intel feed is reference data and survives a workspace reset.
    assert seed_threat_feed(db)["added"] == 0
    assert snapshot_alert_summary(db, settings)["events"] == 0


def test_run_auto_investigation_is_skipped_when_empty_or_already_investigated(
    db: Session, settings: Settings, engine: DetectionEngine
) -> None:
    assert run_auto_investigation(db, settings) is None

    seed_demo(db, settings, engine=engine, reference=REFERENCE, auto_investigate=False)
    first = run_auto_investigation(db, settings, use_llm=False)
    assert first is not None
    assert first["incident_id"].startswith("inc_")
    assert _persisted_totals(db)["investigations"] == 1
    assert _persisted_totals(db)["reports"] == 1

    assert run_auto_investigation(db, settings, use_llm=False) is None
    assert _persisted_totals(db)["investigations"] == 1
    assert _persisted_totals(db)["reports"] == 1

    # Resetting removes the investigation, so the next call investigates again.
    reset_workspace(db)
    assert run_auto_investigation(db, settings) is None


def test_is_seeded_flips_after_a_single_ingested_event(
    db: Session, settings: Settings, engine: DetectionEngine
) -> None:
    sample = get_sample("benign-baseline", REFERENCE)
    assert sample is not None
    assert is_seeded(db) is False
    process_content(db, settings, content=sample["content"], fmt=sample["format"], source="unit", engine=engine)
    assert is_seeded(db) is True
    assert _count(db, Event) == 31
    assert _count(db, Alert) == 0


@pytest.mark.parametrize(
    ("sample_id", "expected_events", "expected_alerts", "expected_incidents"),
    [
        ("web-to-exfil", 13, 7, 1),
        ("recon-to-lateral", 30, 8, 1),
        ("beacon-to-exfil", 17, 3, 1),
        ("benign-baseline", 31, 0, 0),
    ],
)
def test_each_sample_detection_counts(
    db: Session,
    settings: Settings,
    engine: DetectionEngine,
    sample_id: str,
    expected_events: int,
    expected_alerts: int,
    expected_incidents: int,
) -> None:
    sample = get_sample(sample_id, REFERENCE)
    assert sample is not None
    result = process_content(
        db, settings, content=sample["content"], fmt=sample["format"], source=f"unit-{sample_id}", engine=engine
    )
    assert result["stats"]["events_parsed"] == expected_events
    assert result["stats"]["alerts_created"] == expected_alerts
    assert result["stats"]["incidents_created"] == expected_incidents

    counts = _persisted_totals(db)
    assert counts["events"] == expected_events
    assert counts["alerts"] == expected_alerts
    assert counts["incidents"] == expected_incidents

    alerts = db.scalars(select(Alert)).all()
    categories: dict[str, int] = {}
    for alert in alerts:
        categories[alert.category] = categories.get(alert.category, 0) + 1
    assert categories == EXPECTED_RESULTS[sample_id][2]
    assert all(alert.incident_id is None for alert in alerts) if expected_incidents == 0 else all(
        alert.incident_id is not None for alert in alerts
    )
