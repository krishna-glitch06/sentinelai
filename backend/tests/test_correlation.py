"""Correlation / incident-reconstruction tests driven by hand-built alerts."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.constants import CATEGORY_META
from app.models import Alert, Incident, Investigation, Report
from app.services.correlation import (
    alert_time,
    build_incident_graph,
    correlate_alerts,
    graph_stats,
    incident_alert_count,
    incident_categories,
    recompute_incident,
    risk_summary,
)

T0 = datetime(2026, 3, 16, 9, 0, 0)


def _iso(seconds: int) -> str:
    return (T0 + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_alert(
    db: Session,
    category: str,
    *,
    ts: int = 0,
    severity: str | None = None,
    entities: dict[str, Any] | None = None,
    evidence: dict[str, Any] | None = None,
    confidence: float = 0.9,
    status: str = "open",
    source: str = "rule",
    title: str | None = None,
    technique_id: str | None = None,
    technique_name: str | None = None,
    tactic: str | None = None,
    explanation: dict[str, Any] | None = None,
) -> Alert:
    meta = CATEGORY_META.get(category, {})
    alert = Alert(
        title=title or f"{meta.get('label', category)} detection",
        description=f"{category} description",
        severity=severity or meta.get("base_severity", "medium"),
        category=category,
        confidence=confidence,
        tactic=meta.get("tactic", "") if tactic is None else tactic,
        technique_id=(meta.get("technique_id") or None) if technique_id is None else technique_id,
        technique_name=(meta.get("technique_name") or None) if technique_name is None else technique_name,
        stage_order=int(meta.get("stage_order", 0)),
        status=status,
        source=source,
        entities=entities or {},
        evidence={"timestamp": _iso(ts), **(evidence or {})},
        explanation=explanation or {},
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


def incidents(db: Session) -> list[Incident]:
    db.expire_all()
    return list(db.scalars(select(Incident)).all())


def alerts_in(db: Session, incident_id: str) -> list[Alert]:
    db.expire_all()
    return list(db.scalars(select(Alert).where(Alert.incident_id == incident_id)).all())


# ---------------------------------------------------------------------------
# Qualification rules
# ---------------------------------------------------------------------------
def test_two_categories_sharing_a_host_form_a_multi_stage_incident(db: Session, settings: Settings) -> None:
    first = make_alert(
        db,
        "web_attack",
        ts=15,
        entities={"hosts": ["web-01"], "ips": ["203.0.113.50", "10.10.1.20"]},
        evidence={"source_ip": "203.0.113.50", "dest_ip": "10.10.1.20", "host": "web-01"},
        confidence=0.85,
    )
    second = make_alert(
        db,
        "brute_force",
        ts=100,
        entities={"hosts": ["web-01"], "users": ["deploy"], "ips": ["203.0.113.50"]},
        evidence={"source_ip": "203.0.113.50", "host": "web-01", "user": "deploy", "message": "Failed password for deploy"},
        confidence=0.90,
    )

    result = correlate_alerts(db, settings)
    assert result == {"incidents_created": 1, "incidents_updated": 0}

    [incident] = incidents(db)
    assert incident.status == "open"
    assert incident.severity == "high"
    assert incident.title == "Multi-stage attack: Web Attack → Brute Force"
    assert [stage["category"] for stage in incident.attack_chain] == ["web_attack", "brute_force"]
    assert [stage["order"] for stage in incident.attack_chain] == [1, 2]
    assert [stage["alert_count"] for stage in incident.attack_chain] == [1, 1]
    assert incident.mitre_techniques == [
        {"technique_id": "T1190", "technique_name": "Exploit Public-Facing Application", "tactic": "Initial Access", "category": "web_attack"},
        {"technique_id": "T1110", "technique_name": "Brute Force", "tactic": "Credential Access", "category": "brute_force"},
    ]
    # Confidence: strongest 0.90 * 0.6 + mean of top 3 (only two: 0.875) * 0.4 = 0.89
    assert incident.confidence == pytest.approx(0.89)
    assert incident.first_seen == T0 + timedelta(seconds=15)
    assert incident.last_seen == T0 + timedelta(seconds=100)
    assert incident.affected_assets == {
        "hosts": ["web-01"],
        "users": ["deploy"],
        "internal_ips": ["10.10.1.20"],
    }
    assert "correlated 2 detection(s) into a 2-stage sequence: Web Exploitation → Credential Attack" in incident.summary
    assert "Observed scope: 1 host(s) (web-01); 1 account(s) (deploy); external source(s) 203.0.113.50." in incident.summary
    assert "T1190, T1110" in incident.summary

    linked = alerts_in(db, incident.id)
    assert sorted(alert.id for alert in linked) == sorted([first.id, second.id])


def test_same_category_alerts_without_a_critical_alert_do_not_form_an_incident(
    db: Session, settings: Settings
) -> None:
    a = make_alert(db, "brute_force", ts=0, entities={"hosts": ["web-01"]})
    b = make_alert(db, "brute_force", ts=30, entities={"hosts": ["web-01"]})

    assert correlate_alerts(db, settings) == {"incidents_created": 0, "incidents_updated": 0}
    assert incidents(db) == []
    db.expire_all()
    assert db.get(Alert, a.id).incident_id is None
    assert db.get(Alert, b.id).incident_id is None


def test_a_single_critical_alert_creates_an_incident(db: Session, settings: Settings) -> None:
    alert = make_alert(
        db,
        "data_exfiltration",
        ts=42,
        entities={"hosts": ["web-01"], "ips": ["198.51.100.23"]},
        evidence={"source_ip": "10.10.1.20", "dest_ip": "198.51.100.23"},
        confidence=0.93,
    )

    assert correlate_alerts(db, settings) == {"incidents_created": 1, "incidents_updated": 0}
    [incident] = incidents(db)
    assert incident.title == "Critical incident: Data Exfiltration"
    assert incident.severity == "critical"
    assert incident.confidence == 0.93
    assert incident.summary.startswith("Between 2026-03-16 09:00 and 2026-03-16 09:00 UTC")
    assert "Evidence indicates data left the environment" in incident.summary
    assert "Correlated 1 detection(s) into a 1-stage sequence" not in incident.summary
    assert "correlated 1 detection(s) into a 1-stage sequence" in incident.summary
    assert alerts_in(db, incident.id)[0].id == alert.id


def test_alerts_outside_the_correlation_window_do_not_link(db: Session, settings: Settings) -> None:
    make_alert(db, "port_scan", ts=0, entities={"hosts": ["app-03"]}, severity="high")
    make_alert(db, "lateral_movement", ts=60 * 60 * 24 + 1, entities={"hosts": ["app-03"]})

    assert correlate_alerts(db, settings) == {"incidents_created": 0, "incidents_updated": 0}
    assert incidents(db) == []


def test_alert_exactly_at_the_window_boundary_is_still_linked(db: Session, settings: Settings) -> None:
    make_alert(db, "port_scan", ts=0, entities={"hosts": ["app-03"]}, severity="high")
    make_alert(db, "lateral_movement", ts=60 * 60 * 24, entities={"hosts": ["app-03"]})

    assert correlate_alerts(db, settings)["incidents_created"] == 1
    [incident] = incidents(db)
    assert [stage["category"] for stage in incident.attack_chain] == ["port_scan", "lateral_movement"]


def test_alerts_without_shared_entities_stay_separate(db: Session, settings: Settings) -> None:
    make_alert(db, "port_scan", ts=0, entities={"hosts": ["db-01"]}, severity="high")
    make_alert(db, "web_attack", ts=10, entities={"hosts": ["web-02"]}, severity="high")

    assert correlate_alerts(db, settings)["incidents_created"] == 0
    assert incidents(db) == []


def test_entities_are_matched_case_insensitively(db: Session, settings: Settings) -> None:
    make_alert(db, "web_attack", ts=0, entities={"domains": ["C2-Sync.Evil"]})
    make_alert(db, "malware_beacon", ts=10, entities={"domains": ["c2-sync.evil"]})

    assert correlate_alerts(db, settings)["incidents_created"] == 1
    [incident] = incidents(db)
    assert [stage["category"] for stage in incident.attack_chain] == ["web_attack", "malware_beacon"]


def test_transitive_entity_chain_merges_into_one_incident(db: Session, settings: Settings) -> None:
    # A --host--> B --user--> C --domain--> D
    make_alert(db, "port_scan", ts=0, entities={"hosts": ["db-01"], "users": ["svc_backup"]}, severity="medium")
    make_alert(db, "brute_force", ts=60, entities={"users": ["svc_backup"], "domains": ["c2-sync.evil"]})
    make_alert(db, "malware_beacon", ts=120, entities={"domains": ["c2-sync.evil"], "hosts": ["ws-14"]})

    assert correlate_alerts(db, settings)["incidents_created"] == 1
    [incident] = incidents(db)
    assert [stage["category"] for stage in incident.attack_chain] == [
        "port_scan",
        "brute_force",
        "malware_beacon",
    ]
    assert len(alerts_in(db, incident.id)) == 3
    assert incident.summary.startswith("Between 2026-03-16 09:00 and 2026-03-16 09:02 UTC")


def test_false_positive_alerts_are_excluded_from_correlation(db: Session, settings: Settings) -> None:
    make_alert(db, "web_attack", ts=0, entities={"hosts": ["web-01"]})
    make_alert(db, "brute_force", ts=10, entities={"hosts": ["web-01"]}, status="false_positive")

    assert correlate_alerts(db, settings)["incidents_created"] == 0
    assert incidents(db) == []


def test_stage_ordering_uses_attack_taxonomy_not_alert_time(db: Session, settings: Settings) -> None:
    make_alert(db, "data_exfiltration", ts=0, entities={"hosts": ["web-01"]}, severity="high")
    make_alert(db, "web_attack", ts=500, entities={"hosts": ["web-01"]}, severity="high")

    assert correlate_alerts(db, settings)["incidents_created"] == 1
    [incident] = incidents(db)
    # web_attack (stage 2) sorts before data_exfiltration (stage 7) regardless of timestamps.
    assert [stage["category"] for stage in incident.attack_chain] == ["web_attack", "data_exfiltration"]
    assert [stage["order"] for stage in incident.attack_chain] == [1, 2]
    assert incident.title == "Multi-stage attack: Web Attack → Data Exfiltration"
    # Timeline bounds still follow event time.
    assert incident.first_seen == T0
    assert incident.last_seen == T0 + timedelta(seconds=500)


def test_incident_iocs_include_feed_matches_and_observables_from_messages(
    db: Session, settings: Settings
) -> None:
    make_alert(
        db,
        "data_exfiltration",
        ts=0,
        entities={"hosts": ["web-01"], "ips": ["10.10.1.20", "198.51.100.23"]},
        evidence={
            "source_ip": "10.10.1.20",
            "dest_ip": "198.51.100.23",
            "message": (
                "POST https://exfil-drop.bad/upload archive=finance.zip "
                "sha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            ),
        },
        explanation={"matched_indicator": {"value": "198.51.100.23", "indicator_type": "ip"}},
    )

    correlate_alerts(db, settings)
    [incident] = incidents(db)
    by_key = {(item["type"], item["value"]): item for item in incident.iocs}
    assert by_key[("ip", "198.51.100.23")]["malicious"] is True
    assert by_key[("ip", "198.51.100.23")]["threat_type"] == "exfiltration"
    assert by_key[("ip", "198.51.100.23")]["confidence"] == 93
    assert by_key[("domain", "exfil-drop.bad")]["malicious"] is True
    assert by_key[("url", "https://exfil-drop.bad/upload")]["malicious"] is False
    assert by_key[("url", "https://exfil-drop.bad/upload")]["source"] == "Observed in telemetry"
    assert by_key[("sha256", "a" * 64)]["malicious"] is False
    # Internal addresses are never listed as external IOCs.
    assert ("ip", "10.10.1.20") not in by_key


def test_duplicate_alerts_in_same_category_are_grouped_into_one_stage(db: Session, settings: Settings) -> None:
    make_alert(db, "brute_force", ts=0, entities={"hosts": ["web-01"]}, confidence=0.90)
    make_alert(db, "brute_force", ts=30, entities={"hosts": ["web-01"]}, confidence=0.80)
    make_alert(db, "data_exfiltration", ts=60, entities={"hosts": ["web-01"]}, confidence=0.93)

    correlate_alerts(db, settings)
    [incident] = incidents(db)
    brute = next(stage for stage in incident.attack_chain if stage["category"] == "brute_force")
    assert brute["alert_count"] == 2
    assert brute["alert_ids"] and len(brute["alert_ids"]) == 2
    assert brute["confidence"] == pytest.approx(0.85)
    assert brute["first_seen"] == _iso(0)
    assert brute["last_seen"] == _iso(30)
    # Only one technique per category is listed even though two alerts share it.
    assert [item["technique_id"] for item in incident.mitre_techniques] == ["T1110", "T1041"]
    assert incident_alert_count(incident) == 3
    assert incident_categories(incident) == ["brute_force", "data_exfiltration"]


# ---------------------------------------------------------------------------
# Incident evolution / merging
# ---------------------------------------------------------------------------
def test_new_alert_folds_into_existing_incident_and_updates_it(db: Session, settings: Settings) -> None:
    make_alert(db, "port_scan", ts=0, entities={"hosts": ["app-03"], "users": ["svc_backup"]}, severity="medium")
    make_alert(db, "brute_force", ts=60, entities={"hosts": ["app-03"], "users": ["svc_backup"]})
    assert correlate_alerts(db, settings) == {"incidents_created": 1, "incidents_updated": 0}
    [incident] = incidents(db)
    original_title = incident.title
    assert original_title == "Multi-stage attack: Port Scan → Brute Force"

    make_alert(db, "lateral_movement", ts=120, entities={"users": ["svc_backup"], "hosts": ["app-03"]})
    assert correlate_alerts(db, settings) == {"incidents_created": 0, "incidents_updated": 1}
    [updated] = incidents(db)
    assert updated.id == incident.id
    assert updated.title == "Multi-stage attack: Port Scan → Brute Force → Lateral Movement"
    assert len(alerts_in(db, updated.id)) == 3

    # Re-running with no new alerts is a no-op.
    assert correlate_alerts(db, settings) == {"incidents_created": 0, "incidents_updated": 0}


def test_resolved_incident_stays_resolved_until_membership_changes(db: Session, settings: Settings) -> None:
    make_alert(db, "port_scan", ts=0, entities={"hosts": ["app-03"]}, severity="high")
    make_alert(db, "lateral_movement", ts=60, entities={"hosts": ["app-03"]})
    correlate_alerts(db, settings)
    [incident] = incidents(db)
    incident.status = "resolved"
    db.add(incident)
    db.commit()

    assert correlate_alerts(db, settings) == {"incidents_created": 0, "incidents_updated": 0}
    assert incidents(db)[0].status == "resolved"

    make_alert(db, "privilege_escalation", ts=120, entities={"hosts": ["app-03"]})
    assert correlate_alerts(db, settings) == {"incidents_created": 0, "incidents_updated": 1}
    [reopened] = incidents(db)
    assert reopened.id == incident.id
    assert reopened.status == "open"
    assert len(reopened.attack_chain) == 3


def test_cluster_touching_two_incidents_merges_them_into_the_oldest(db: Session, settings: Settings) -> None:
    # Incident A (oldest): web_attack + brute_force on web-01
    a1 = make_alert(db, "web_attack", ts=0, entities={"hosts": ["web-01"]})
    make_alert(db, "brute_force", ts=60, entities={"hosts": ["web-01"]})
    # Incident B: malware_beacon + data_exfiltration on ws-14
    make_alert(db, "malware_beacon", ts=10, entities={"hosts": ["ws-14"]})
    b2 = make_alert(
        db,
        "data_exfiltration",
        ts=70,
        entities={"hosts": ["ws-14"]},
        severity="high",
    )
    # Correlate A and B separately: they share nothing yet.
    assert correlate_alerts(db, settings) == {"incidents_created": 2, "incidents_updated": 0}
    found = {incident.id: incident for incident in incidents(db)}
    assert len(found) == 2
    incident_a = next(item for item in found.values() if any(s["category"] == "web_attack" for s in item.attack_chain))
    incident_b = next(item for item in found.values() if item.id != incident_a.id)
    # Attach an investigation and a report to the doomed incident B.
    db.add(Investigation(incident_id=incident_b.id, status="completed", conclusion="old investigation"))
    db.add(Report(incident_id=incident_b.id, title="old report", content="# old"))
    db.commit()
    a_host = "web-01"
    b_host = "ws-14"
    if incident_a.created_at > incident_b.created_at or (
        incident_a.created_at == incident_b.created_at and incident_a.id > incident_b.id
    ):
        incident_a, incident_b = incident_b, incident_a
        a_host, b_host = b_host, a_host
    survivor_id, doomed_id = incident_a.id, incident_b.id

    # A bridge alert: shares web-01 with A and ws-14 with B.
    bridge = make_alert(db, "privilege_escalation", ts=120, entities={"hosts": [a_host, b_host]}, severity="high")
    result = correlate_alerts(db, settings)
    assert result["incidents_created"] == 0
    assert result["incidents_updated"] == 1

    remaining = incidents(db)
    assert [incident.id for incident in remaining] == [survivor_id]
    merged = remaining[0]
    assert db.get(Incident, doomed_id) is None
    assert {stage["category"] for stage in merged.attack_chain} == {
        "web_attack",
        "brute_force",
        "privilege_escalation",
        "malware_beacon",
        "data_exfiltration",
    }
    assert len(alerts_in(db, survivor_id)) == 5
    db.expire_all()
    assert db.get(Alert, a1.id).incident_id == survivor_id
    assert db.get(Alert, b2.id).incident_id == survivor_id
    assert db.get(Alert, bridge.id).incident_id == survivor_id
    moved_reports = list(db.scalars(select(Report).where(Report.incident_id == survivor_id)).all())
    moved_investigations = list(
        db.scalars(select(Investigation).where(Investigation.incident_id == survivor_id)).all()
    )
    assert [report.title for report in moved_reports] == ["old report"]
    assert [inv.conclusion for inv in moved_investigations] == ["old investigation"]
    assert merged.severity == "high"  # the only critical-category alert was explicitly raised to high
    assert merged.summary.startswith("Between 2026-03-16 09:00 and 2026-03-16 09:02 UTC")


# ---------------------------------------------------------------------------
# recompute_incident
# ---------------------------------------------------------------------------
def _incident_with_two_alerts(db: Session, settings: Settings) -> tuple[str, Alert, Alert]:
    first = make_alert(db, "web_attack", ts=0, entities={"hosts": ["web-01"]}, confidence=0.80)
    second = make_alert(db, "brute_force", ts=60, entities={"hosts": ["web-01"]}, confidence=0.90)
    correlate_alerts(db, settings)
    [incident] = incidents(db)
    return incident.id, first, second


def test_recompute_incident_rebuilds_fields_from_remaining_alerts(db: Session, settings: Settings) -> None:
    incident_id, first, second = _incident_with_two_alerts(db, settings)
    # Simulate the caller (alert triage) marking one alert as a false positive and unlinking it.
    db.expire_all()
    alert = db.get(Alert, second.id)
    assert alert is not None
    alert.status = "false_positive"
    alert.incident_id = None
    db.add(alert)
    db.commit()

    updated = recompute_incident(db, incident_id)
    assert updated is not None
    assert updated.id == incident_id
    assert [stage["category"] for stage in updated.attack_chain] == ["web_attack"]
    assert updated.title == "High incident: Web Attack"
    assert updated.confidence == 0.80
    assert updated.severity == "high"
    assert updated.mitre_techniques[0]["technique_id"] == "T1190"
    assert updated.first_seen == T0
    assert updated.last_seen == T0
    db.expire_all()
    assert db.get(Alert, first.id).incident_id == incident_id


def test_recompute_incident_deletes_incident_when_no_alerts_remain(db: Session, settings: Settings) -> None:
    incident_id, first, second = _incident_with_two_alerts(db, settings)
    for alert_id in (first.id, second.id):
        db.expire_all()
        alert = db.get(Alert, alert_id)
        assert alert is not None
        alert.status = "false_positive"
        alert.incident_id = None
        db.add(alert)
        db.commit()

    assert recompute_incident(db, incident_id) is None
    assert int(db.scalar(select(func.count()).select_from(Incident)) or 0) == 0


def test_recompute_incident_returns_none_for_missing_ids(db: Session) -> None:
    assert recompute_incident(db, None) is None
    assert recompute_incident(db, "inc_missing") is None


# ---------------------------------------------------------------------------
# Graph + helper functions
# ---------------------------------------------------------------------------
def test_build_incident_graph_models_alerts_and_entities() -> None:
    alert = Alert(
        id="alt_1",
        title="SQL injection blocked",
        description="desc",
        severity="high",
        category="web_attack",
        confidence=0.85,
        source="rule",
        entities={
            "ips": ["203.0.113.50", "10.10.1.20"],
            "hosts": ["web-01"],
            "users": ["deploy"],
            "domains": ["c2-sync.evil"],
        },
        evidence={"source_ip": "203.0.113.50", "dest_ip": "10.10.1.20"},
    )

    payload = build_incident_graph([alert])
    nodes = {node["id"]: node for node in payload["nodes"]}
    assert set(nodes) == {
        "alert:alt_1",
        "ip:203.0.113.50",
        "ip:10.10.1.20",
        "host:web-01",
        "user:deploy",
        "domain:c2-sync.evil",
    }
    alert_node = nodes["alert:alt_1"]
    assert alert_node["type"] == "alert"
    assert alert_node["label"] == "Web Attack"
    assert alert_node["detail"] == "SQL injection blocked"
    assert alert_node["severity"] == "high"
    assert alert_node["confidence"] == 0.85
    assert nodes["ip:203.0.113.50"]["subtype"] == "external"
    assert nodes["ip:203.0.113.50"]["type"] == "ip"
    assert nodes["ip:10.10.1.20"]["subtype"] == "internal"
    assert nodes["host:web-01"]["type"] == "host"
    assert nodes["user:deploy"]["type"] == "user"
    assert nodes["domain:c2-sync.evil"]["type"] == "domain"

    edges = {(edge["source"], edge["target"]): edge["relation"] for edge in payload["edges"]}
    assert edges == {
        ("alert:alt_1", "ip:203.0.113.50"): "source",
        ("alert:alt_1", "ip:10.10.1.20"): "target",
        ("alert:alt_1", "host:web-01"): "host",
        ("alert:alt_1", "user:deploy"): "account",
        ("alert:alt_1", "domain:c2-sync.evil"): "domain",
    }
    assert graph_stats(payload) == {
        "nodes": 6,
        "edges": 5,
        "by_type": {"alert": 1, "ip": 2, "host": 1, "user": 1, "domain": 1},
    }


def test_graph_relation_is_involved_when_source_and_destination_match() -> None:
    alert = Alert(
        id="alt_2",
        title="Self-directed",
        severity="low",
        category="anomalous_activity",
        confidence=0.7,
        source="anomaly_model",
        entities={"ips": ["10.10.4.21"]},
        evidence={"source_ip": "10.10.4.21", "dest_ip": "10.10.4.21"},
    )
    payload = build_incident_graph([alert])
    assert payload["edges"] == [{"source": "alert:alt_2", "target": "ip:10.10.4.21", "relation": "involved"}]
    assert payload["nodes"][0]["label"] == "Anomaly"


def test_graph_handles_unknown_category_and_empty_entities() -> None:
    alert = Alert(
        id="alt_3",
        title="Mystery",
        severity="medium",
        category="custom_behaviour",
        confidence=0.5,
        source="rule",
        entities={},
        evidence={},
    )
    payload = build_incident_graph([alert])
    assert len(payload["nodes"]) == 1
    assert payload["nodes"][0]["label"] == "Custom Behaviour"
    assert payload["edges"] == []


def test_risk_summary_and_alert_time_fallbacks() -> None:
    incident = Incident(severity="critical", confidence=0.91)
    assert risk_summary(incident) == {"severity": "critical", "severity_score": 1.0, "confidence": 0.91}

    created = datetime(2026, 1, 2, 3, 4, 5)
    no_timestamp = Alert(title="x", severity="low", category="anomalous_activity", confidence=0.5, created_at=created)
    assert alert_time(no_timestamp) == created
    bad_timestamp = Alert(
        title="x",
        severity="low",
        category="anomalous_activity",
        confidence=0.5,
        created_at=created,
        evidence={"timestamp": "not-a-date"},
    )
    assert alert_time(bad_timestamp) == created
    with_offset = Alert(
        title="x",
        severity="low",
        category="anomalous_activity",
        confidence=0.5,
        created_at=created,
        evidence={"timestamp": "2026-03-16T10:00:00+02:00"},
    )
    assert alert_time(with_offset) == datetime(2026, 3, 16, 8, 0, 0)
