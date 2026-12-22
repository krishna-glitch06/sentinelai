"""Ingestion pipeline tests: detection policy, persistence, correlation across batches."""

from __future__ import annotations

import json
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import Alert, Event, Incident
from app.services.demo import build_samples, get_sample, is_seeded, reset_workspace, seed_demo
from app.services.ml.engine import DetectionEngine
from app.services.pipeline import IngestError, process_content
from app.services.threat_intel import seed_threat_feed


def csv_flow(**overrides: Any) -> str:
    row = {
        "timestamp": "2026-03-16T10:00:00Z",
        "source_ip": "10.10.4.21",
        "dest_ip": "198.51.100.200",
        "dest_port": 443,
        "protocol": "https",
        "action": "flow",
        "host": "ws-21",
        "user": "amara.okafor",
        "bytes_in": 2_000_000,
        "bytes_out": 300_000,
        "duration_sec": 12.5,
        "message": "HTTPS GET https://portal.contoso.example/dashboard",
    }
    row.update(overrides)
    columns = list(row)
    return ",".join(columns) + "\n" + ",".join(str(row[column]) for column in columns)


# ---------------------------------------------------------------------------
# A stub engine lets us exercise every branch of the alert policy exactly.
# ---------------------------------------------------------------------------
def fake_result(
    label: str = "benign",
    *,
    confidence: float = 0.5,
    anomaly: float = 0.1,
    is_anomaly: bool = False,
    summary: str | None = None,
) -> dict[str, Any]:
    return {
        "predicted_label": label,
        "classifier_confidence": confidence,
        "anomaly_score": anomaly,
        "is_anomaly": is_anomaly,
        "probabilities": {"benign": round(1 - confidence, 4), label: confidence}
        if label != "benign"
        else {"benign": 1.0},
        "explanation": {
            "method": "occlusion" if label != "benign" else "z_score_deviation",
            "impact_kind": "probability_delta" if label != "benign" else "z_score",
            "predicted_label": label,
            "confidence": confidence,
            "anomaly_score": anomaly,
            "top_features": [],
            "summary": summary or f"Model summary for {label}",
        },
    }


class FakeEngine:
    """Returns pre-canned analysis results in order (cycled to batch size)."""

    def __init__(self, results: list[dict[str, Any]]) -> None:
        self.results = results

    def analyze(self, features_list: list[dict[str, float]]) -> list[dict[str, Any]]:
        assert len(self.results) >= len(features_list)
        return [dict(result) for result in self.results[: len(features_list)]]


def make_settings(settings: Settings, **overrides: Any) -> Settings:
    return settings.model_copy(update=overrides)


# ---------------------------------------------------------------------------
# Ingest errors
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("content", "fmt"),
    [
        ("", "auto"),
        ("   \n\t  ", "syslog"),
        ("hello world\nthis is not json", "json"),
        ("<xml>nope</xml>", "xml"),
    ],
)
def test_bad_input_raises_ingest_error(db: Session, settings: Settings, content: str, fmt: str) -> None:
    with pytest.raises(IngestError):
        process_content(db, settings, content=content, fmt=fmt)
    assert int(db.scalar(select(func.count()).select_from(Event)) or 0) == 0


# ---------------------------------------------------------------------------
# ML policy with a stub engine
# ---------------------------------------------------------------------------
def test_ml_classifier_alert_is_created_for_confident_attack(db: Session, settings: Settings) -> None:
    engine = FakeEngine([fake_result("port_scan", confidence=0.95, anomaly=0.5, summary="Port scan pattern")])
    result = process_content(db, settings, content=csv_flow(), fmt="csv", engine=engine)  # type: ignore[arg-type]
    stats = result["stats"]
    assert stats["events_parsed"] == 1
    assert stats["alerts_created"] == 1
    assert stats["incidents_created"] == 0  # single category, no critical alert => no incident
    alert = result["alerts"][0]
    assert alert.source == "ml_classifier"
    assert alert.category == "port_scan"
    assert alert.severity == "high"  # base severity medium is raised at >= 90% confidence
    assert alert.confidence == 0.95
    assert alert.technique_id == "T1046"
    assert alert.title == "ML detection: Network Reconnaissance from 10.10.4.21"
    assert alert.description == "Port scan pattern"
    assert alert.entities["ips"] == ["10.10.4.21", "198.51.100.200"]
    assert alert.entities["hosts"] == ["ws-21"]
    assert alert.evidence["reason"].startswith("classifier predicted port_scan with 95% confidence")
    assert alert.explanation["rule"] is False
    assert alert.explanation["reason"].startswith("classifier predicted port_scan")
    assert alert.explanation["predicted_label"] == "port_scan"
    assert alert.explanation["impact_kind"] == "probability_delta"
    assert alert.incident_id is None


def test_port_scan_ml_alert_keeps_medium_below_ninety_percent(db: Session, settings: Settings) -> None:
    engine = FakeEngine([fake_result("port_scan", confidence=0.80)])
    result = process_content(db, settings, content=csv_flow(), fmt="csv", engine=engine)  # type: ignore[arg-type]
    alert = result["alerts"][0]
    assert alert.severity == "medium"


def test_ml_alert_below_threshold_is_suppressed(db: Session, settings: Settings) -> None:
    engine = FakeEngine([fake_result("data_exfiltration", confidence=0.65)])
    result = process_content(db, settings, content=csv_flow(), fmt="csv", engine=engine)  # type: ignore[arg-type]
    assert result["alerts"] == []
    assert result["stats"]["anomalies_detected"] == 0
    # Event is still persisted with its ML attributes.
    event = db.scalars(select(Event)).one()
    assert event.predicted_label == "data_exfiltration"
    assert event.classifier_confidence == 0.65


def test_ml_alert_is_skipped_when_a_rule_already_covered_the_same_event_category(
    db: Session, settings: Settings
) -> None:
    content = csv_flow(
        action="web_request",
        message="GET /catalog.php?id=7 UNION SELECT username,password FROM users-- HTTP/1.1 500",
    )
    engine = FakeEngine([fake_result("web_attack", confidence=0.97)])
    result = process_content(db, settings, content=content, fmt="csv", engine=engine)  # type: ignore[arg-type]
    assert [(alert.source, alert.category) for alert in result["alerts"]] == [("rule", "web_attack")]
    assert result["alerts"][0].explanation["rule"] is True
    assert "ml_context" in result["alerts"][0].explanation


def test_ml_alerts_are_deduplicated_per_category_and_entity(db: Session, settings: Settings) -> None:
    header = "timestamp,source_ip,dest_ip,dest_port,protocol,action,host,user,bytes_in,bytes_out,duration_sec,message"
    same_source = "\n".join(
        [
            header,
            "2026-03-16T10:00:00Z,203.0.113.60,10.10.1.20,443,https,web_request,web-01,,1000,500,1,r1",
            "2026-03-16T10:00:10Z,203.0.113.60,10.10.1.20,443,https,web_request,web-01,,1000,500,1,r2",
            "2026-03-16T10:00:20Z,203.0.113.61,10.10.1.20,443,https,web_request,web-01,,1000,500,1,r3",
        ]
    )
    engine = FakeEngine([fake_result("brute_force", confidence=0.93)] * 3)
    result = process_content(db, settings, content=same_source, fmt="csv", engine=engine)  # type: ignore[arg-type]
    ml_alerts = [alert for alert in result["alerts"] if alert.source == "ml_classifier"]
    assert len(ml_alerts) == 2  # one per source IP, not one per event
    assert sorted(alert.entities["ips"][0] for alert in ml_alerts) == ["203.0.113.60", "203.0.113.61"]
    # With a single category and no critical alert the two alerts stay un-correlated.
    assert result["stats"]["incidents_created"] == 0


def test_rule_for_other_category_does_not_cover_classifier_alert(db: Session, settings: Settings) -> None:
    # The web_attack rule fires, but the classifier predicts brute_force for the same event:
    # both alerts are kept because the (category, entity) pair differs.
    content = csv_flow(
        action="web_request",
        message="GET /catalog.php?id=7 UNION SELECT username,password FROM users-- HTTP/1.1 500",
    )
    engine = FakeEngine([fake_result("brute_force", confidence=0.91)])
    result = process_content(db, settings, content=content, fmt="csv", engine=engine)  # type: ignore[arg-type]
    assert sorted((alert.source, alert.category) for alert in result["alerts"]) == [
        ("ml_classifier", "brute_force"),
        ("rule", "web_attack"),
    ]


def test_benign_classification_alone_never_creates_ml_alert(db: Session, settings: Settings) -> None:
    engine = FakeEngine([fake_result("benign", confidence=0.93, anomaly=0.2, is_anomaly=False)])
    result = process_content(db, settings, content=csv_flow(), fmt="csv", engine=engine)  # type: ignore[arg-type]
    assert result["alerts"] == []


# ---------------------------------------------------------------------------
# Unsupervised anomaly alerts
# ---------------------------------------------------------------------------
def test_anomaly_alert_for_unclassified_outlier(db: Session, settings: Settings) -> None:
    engine = FakeEngine([fake_result("benign", confidence=0.4, anomaly=0.91, is_anomaly=True, summary="Odd flow")])
    result = process_content(db, settings, content=csv_flow(), fmt="csv", engine=engine)  # type: ignore[arg-type]
    assert len(result["alerts"]) == 1
    alert = result["alerts"][0]
    assert alert.source == "anomaly_model"
    assert alert.category == "anomalous_activity"
    assert alert.severity == "medium"  # 0.91 < 0.93
    assert alert.confidence == 0.91
    assert alert.technique_id is None
    assert alert.title == "Unclassified anomaly from 10.10.4.21"
    assert "IsolationForest anomaly score 0.91" in alert.evidence["reason"]
    assert alert.description == "Odd flow"
    assert alert.explanation["rule"] is False


def test_very_high_anomaly_score_is_high_severity(db: Session, settings: Settings) -> None:
    engine = FakeEngine([fake_result("benign", confidence=0.3, anomaly=0.96, is_anomaly=True)])
    result = process_content(db, settings, content=csv_flow(), fmt="csv", engine=engine)  # type: ignore[arg-type]
    assert result["alerts"][0].severity == "high"


def test_anomaly_alert_requires_benign_classification(db: Session, settings: Settings) -> None:
    # Attacker-like event is already handled by the classifier; no anomaly alert on top.
    engine = FakeEngine([fake_result("brute_force", confidence=0.9, anomaly=0.99, is_anomaly=True)])
    result = process_content(db, settings, content=csv_flow(), fmt="csv", engine=engine)  # type: ignore[arg-type]
    assert [alert.source for alert in result["alerts"]] == ["ml_classifier"]


def test_anomaly_alert_respects_threshold(db: Session, settings: Settings) -> None:
    engine = FakeEngine([fake_result("benign", confidence=0.3, anomaly=0.79, is_anomaly=True)])
    result = process_content(db, settings, content=csv_flow(), fmt="csv", engine=engine)  # type: ignore[arg-type]
    assert result["alerts"] == []
    assert result["stats"]["anomalies_detected"] == 1

    strict = make_settings(settings, anomaly_alert_threshold=0.95)
    engine = FakeEngine([fake_result("benign", confidence=0.3, anomaly=0.90, is_anomaly=True)])
    result = process_content(db, strict, content=csv_flow(), fmt="csv", engine=engine)  # type: ignore[arg-type]
    assert result["alerts"] == []


def test_anomaly_alert_fires_once_per_entity_per_batch(db: Session, settings: Settings) -> None:
    header = "timestamp,source_ip,dest_ip,dest_port,protocol,action,host,user,bytes_in,bytes_out,duration_sec,message"
    rows = [
        header,
        "2026-03-16T10:00:00Z,10.10.4.21,198.51.100.200,443,https,flow,ws-21,amara.okafor,1000,2000,1,a",
        "2026-03-16T10:00:10Z,10.10.4.21,198.51.100.200,443,https,flow,ws-21,amara.okafor,1000,2000,1,b",
        "2026-03-16T10:00:20Z,10.10.4.22,198.51.100.200,443,https,flow,ws-22,liam.chen,1000,2000,1,c",
    ]
    engine = FakeEngine(
        [fake_result("benign", confidence=0.3, anomaly=0.94, is_anomaly=True)] * 3
    )
    result = process_content(db, settings, content="\n".join(rows), fmt="csv", engine=engine)  # type: ignore[arg-type]
    anomalies = [alert for alert in result["alerts"] if alert.source == "anomaly_model"]
    assert len(anomalies) == 2
    assert sorted(alert.entities["ips"][0] for alert in anomalies) == ["10.10.4.21", "10.10.4.22"]
    # The first anomalous event per entity is the one that raised the alert.
    assert sorted(alert.evidence["timestamp"] for alert in anomalies) == [
        "2026-03-16T10:00:00Z",
        "2026-03-16T10:00:20Z",
    ]


def test_custom_thresholds_are_respected_for_classifier(db: Session, settings: Settings) -> None:
    strict = make_settings(settings, ml_alert_threshold=0.98)
    engine = FakeEngine([fake_result("malware_beacon", confidence=0.90)])
    result = process_content(db, strict, content=csv_flow(), fmt="csv", engine=engine)  # type: ignore[arg-type]
    assert result["alerts"] == []


# ---------------------------------------------------------------------------
# Demo scenarios end-to-end (real DetectionEngine trained on synthetic data)
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def demo_engine() -> DetectionEngine:
    return DetectionEngine()


def _ingest(db: Session, settings: Settings, engine: DetectionEngine, sample_id: str) -> dict[str, Any]:
    sample = get_sample(sample_id)
    assert sample is not None
    return process_content(db, settings, content=sample["content"], fmt=sample["format"], source=sample["source"], engine=engine)


def test_sample_catalogue_contains_four_unique_scenarios() -> None:
    samples = build_samples()
    assert [sample["id"] for sample in samples] == [
        "web-to-exfil",
        "recon-to-lateral",
        "beacon-to-exfil",
        "benign-baseline",
    ]
    for sample in samples:
        assert set(sample) >= {"id", "title", "subtitle", "description", "format", "source", "content", "highlights"}
        assert sample["format"] in {"json", "syslog", "csv"}
        assert sample["content"].strip()
        assert sample["highlights"]
    assert get_sample("missing") is None


def test_scenario_web_to_exfil_builds_full_chain(db: Session, settings: Settings, demo_engine: DetectionEngine) -> None:
    result = _ingest(db, settings, demo_engine, "web-to-exfil")
    stats = result["stats"]
    assert stats["events_parsed"] == 13
    assert stats["lines_skipped"] == 0
    assert stats["incidents_created"] == 1
    assert {"web_attack", "brute_force", "privilege_escalation", "data_exfiltration"} <= set(stats["by_category"])
    assert stats["by_category"]["brute_force"] == 3  # brute force, credential compromise, ML alert

    incident = result["incidents"][0]
    assert incident.severity == "critical"
    assert incident.status == "open"
    assert [stage["category"] for stage in incident.attack_chain] == [
        "web_attack",
        "brute_force",
        "privilege_escalation",
        "data_exfiltration",
    ]
    assert [stage["order"] for stage in incident.attack_chain] == [1, 2, 3, 4]
    assert incident.title == "Multi-stage attack: Web Attack → Brute Force → Privilege Escalation → Data Exfiltration"
    assert incident.summary.startswith("Between ")
    techniques = [item["technique_id"] for item in incident.mitre_techniques]
    assert techniques == ["T1190", "T1110", "T1078", "T1548", "T1041"]
    iocs = {(item["type"], item["value"]): item for item in incident.iocs}
    assert iocs[("ip", "203.0.113.50")]["malicious"] is False
    assert iocs[("ip", "198.51.100.23")]["malicious"] is True
    assert iocs[("ip", "198.51.100.23")]["threat_type"] == "exfiltration"
    assert iocs[("url", "http://198.51.100.23/upload")]["malicious"] is True
    assert incident.affected_assets["hosts"] == ["web-01"]
    assert "deploy" in incident.affected_assets["users"]
    assert incident.affected_assets["internal_ips"] == ["10.10.1.20"]
    assert 0.9 <= incident.confidence <= 1.0

    # Every alert from the batch is linked to the incident.
    for alert in result["alerts"]:
        assert alert.incident_id == incident.id
    sources = sorted({alert.source for alert in result["alerts"]})
    assert sources == ["ml_classifier", "rule"]

    # Alert evidence is complete and JSON-serialisable for the UI.
    exfil = next(alert for alert in result["alerts"] if alert.category == "data_exfiltration")
    assert exfil.severity == "critical"
    assert exfil.evidence["features"]["bytes_out_mb"] == 940.0
    assert exfil.evidence["dest_ip"] == "198.51.100.23"
    assert set(exfil.evidence["ml"]) == {
        "predicted_label",
        "classifier_confidence",
        "anomaly_score",
        "is_anomaly",
        "explanation_summary",
    }
    json.dumps(exfil.evidence)
    json.dumps(exfil.explanation)


def test_scenario_recon_to_lateral_builds_full_chain(db: Session, settings: Settings, demo_engine: DetectionEngine) -> None:
    result = _ingest(db, settings, demo_engine, "recon-to-lateral")
    stats = result["stats"]
    assert stats["events_parsed"] == 30
    assert stats["incidents_created"] == 1
    assert {"port_scan", "brute_force", "privilege_escalation", "lateral_movement"} <= set(stats["by_category"])

    incident = result["incidents"][0]
    assert incident.severity == "critical"  # credential compromise alert is critical
    assert [stage["category"] for stage in incident.attack_chain] == [
        "port_scan",
        "brute_force",
        "privilege_escalation",
        "lateral_movement",
    ]
    techniques = [item["technique_id"] for item in incident.mitre_techniques]
    assert techniques == ["T1046", "T1110", "T1078", "T1548", "T1021"]
    intel = [alert for alert in result["alerts"] if alert.source == "threat_intel"]
    assert len(intel) == 1
    assert intel[0].explanation["matched_indicator"]["value"] == "192.0.2.77"
    assert "192.0.2.77" in incident.affected_assets["internal_ips"] + [
        ioc["value"] for ioc in incident.iocs
    ]
    lateral = next(alert for alert in result["alerts"] if alert.category == "lateral_movement")
    assert "svc_backup" in lateral.title
    assert lateral.entities["users"] == ["svc_backup"]


def test_scenario_beacon_to_exfil_is_detected_by_ml_and_intel(
    db: Session, settings: Settings, demo_engine: DetectionEngine
) -> None:
    result = _ingest(db, settings, demo_engine, "beacon-to-exfil")
    stats = result["stats"]
    assert stats["events_parsed"] == 17  # trailing blank CSV line is ignored
    assert stats["incidents_created"] == 1
    assert stats["by_category"] == {"malware_beacon": 2, "data_exfiltration": 1}

    sources = sorted(alert.source for alert in result["alerts"])
    assert sources == ["ml_classifier", "rule", "threat_intel"]
    intel = next(alert for alert in result["alerts"] if alert.source == "threat_intel")
    assert intel.category == "malware_beacon"
    assert intel.severity == "critical"
    assert "203.0.113.99" in intel.title
    ml = next(alert for alert in result["alerts"] if alert.source == "ml_classifier")
    assert ml.category == "malware_beacon"
    assert ml.source == "ml_classifier"

    incident = result["incidents"][0]
    assert [stage["category"] for stage in incident.attack_chain] == ["malware_beacon", "data_exfiltration"]
    assert [item["technique_id"] for item in incident.mitre_techniques] == ["T1071", "T1041"]
    malicious_domains = {item["value"] for item in incident.iocs if item["type"] == "domain" and item["malicious"]}
    assert {"c2-sync.evil", "exfil-drop.bad"} <= malicious_domains
    assert incident.affected_assets["hosts"] == ["ws-14"]
    assert incident.affected_assets["users"] == ["j.okafor"]


def test_scenario_benign_baseline_produces_no_alerts(db: Session, settings: Settings, demo_engine: DetectionEngine) -> None:
    result = _ingest(db, settings, demo_engine, "benign-baseline")
    stats = result["stats"]
    assert stats["events_parsed"] == 31
    assert stats["alerts_created"] == 0
    assert stats["incidents_created"] == 0
    assert stats["by_category"] == {}
    assert result["alerts"] == []
    assert result["incidents"] == []
    # The events are still stored for analytics.
    assert int(db.scalar(select(func.count()).select_from(Event)) or 0) == 31


# ---------------------------------------------------------------------------
# Cross-batch correlation
# ---------------------------------------------------------------------------
def test_alerts_correlate_across_batches_and_update_existing_incidents(
    db: Session, settings: Settings, demo_engine: DetectionEngine
) -> None:
    sample = get_sample("web-to-exfil")
    assert sample is not None
    lines = sample["content"].splitlines()
    first_batch = "\n".join(lines[:2])  # web requests only
    rest = "\n".join(lines[2:])

    first = process_content(db, settings, content=first_batch, fmt="json", source="batch-1", engine=demo_engine)
    assert first["stats"]["events_parsed"] == 2
    # One web_attack alert from the rule and one from the classifier (different events).
    assert first["stats"]["alerts_created"] == 2
    assert sorted((alert.source, alert.category) for alert in first["alerts"]) == [
        ("ml_classifier", "web_attack"),
        ("rule", "web_attack"),
    ]
    # Single attack category, no critical alert yet => no incident.
    assert first["stats"]["incidents_created"] == 0
    first_alert_ids = [alert.id for alert in first["alerts"]]

    second = process_content(db, settings, content=rest, fmt="json", source="batch-2", engine=demo_engine)
    assert second["stats"]["incidents_created"] == 1
    incident = second["incidents"][0]
    # The two web_attack alerts raised earlier are correlated with the new alerts,
    # so the incident spans all four stages even though this batch contained no web stage.
    assert [stage["category"] for stage in incident.attack_chain] == [
        "web_attack",
        "brute_force",
        "privilege_escalation",
        "data_exfiltration",
    ]
    # The earlier standalone alerts were pulled into the new incident.
    db.expire_all()
    for alert_id in first_alert_ids:
        earlier = db.get(Alert, alert_id)
        assert earlier is not None and earlier.incident_id == incident.id
    assert int(db.scalar(select(func.count()).select_from(Incident)) or 0) == 1

    # Replaying the same batch folds fresh alerts into the existing incident.
    replay = process_content(db, settings, content=sample["content"], fmt="json", source="batch-3", engine=demo_engine)
    assert replay["stats"]["incidents_created"] == 0
    assert replay["stats"]["incidents_updated"] == 1
    assert int(db.scalar(select(func.count()).select_from(Incident)) or 0) == 1
    db.expire_all()
    current = db.get(Incident, incident.id)
    assert current is not None
    assert len(current.attack_chain) == 4
    alerts_linked = int(db.scalar(select(func.count()).select_from(Alert).where(Alert.incident_id == incident.id)) or 0)
    assert alerts_linked == 2 + second["stats"]["alerts_created"] + replay["stats"]["alerts_created"]


# ---------------------------------------------------------------------------
# Demo seeding
# ---------------------------------------------------------------------------
def test_seed_demo_is_idempotent_and_force_resets(db: Session, settings: Settings, demo_engine: DetectionEngine) -> None:
    seed_threat_feed(db)
    assert is_seeded(db) is False
    first = seed_demo(db, settings, engine=demo_engine, auto_investigate=True)
    assert first["seeded"] is True
    assert len(first["samples"]) == 4
    assert first["auto_investigation"] is not None

    events = int(db.scalar(select(func.count()).select_from(Event)) or 0)
    alerts = int(db.scalar(select(func.count()).select_from(Alert)) or 0)
    incidents = int(db.scalar(select(func.count()).select_from(Incident)) or 0)
    assert events == 91
    assert incidents == 3
    assert alerts >= 15

    again = seed_demo(db, settings, engine=demo_engine)
    assert again["seeded"] is False
    assert again["samples"] == []
    assert int(db.scalar(select(func.count()).select_from(Event)) or 0) == events

    forced = seed_demo(db, settings, engine=demo_engine, force=True, auto_investigate=False)
    assert forced["seeded"] is True
    assert forced["auto_investigation"] is None
    assert int(db.scalar(select(func.count()).select_from(Event)) or 0) == events
    assert int(db.scalar(select(func.count()).select_from(Incident)) or 0) == incidents
    assert int(db.scalar(select(func.count()).select_from(Alert)) or 0) == alerts


def test_seeded_incidents_cover_the_three_attack_scenarios(db: Session, settings: Settings, demo_engine: DetectionEngine) -> None:
    seed_threat_feed(db)
    seed_demo(db, settings, engine=demo_engine, auto_investigate=False)
    incidents = list(db.scalars(select(Incident)).all())
    assert len(incidents) == 3
    chains = {tuple(stage["category"] for stage in incident.attack_chain) for incident in incidents}
    assert chains == {
        ("web_attack", "brute_force", "privilege_escalation", "data_exfiltration"),
        ("port_scan", "brute_force", "privilege_escalation", "lateral_movement"),
        ("malware_beacon", "data_exfiltration"),
    }
    for incident in incidents:
        assert incident.severity == "critical"
        assert incident.confidence >= 0.9
        assert incident.status == "open"
        assert incident.iocs
        assert incident.affected_assets["hosts"]
        assert "→" in incident.title

    # Each alert belongs to exactly one incident: scenarios never bleed into each other.
    alerts = list(db.scalars(select(Alert)).all())
    assert all(alert.incident_id for alert in alerts)
    by_incident: dict[str, set[str]] = {}
    for alert in alerts:
        by_incident.setdefault(alert.incident_id, set()).add(alert.entities["hosts"][0])
    host_groups = [hosts for hosts in by_incident.values()]
    assert sorted(sorted(group) for group in host_groups) == [["app-03", "db-01"], ["web-01"], ["ws-14"]]


def test_reset_workspace_clears_everything(db: Session, settings: Settings, demo_engine: DetectionEngine) -> None:
    seed_demo(db, settings, engine=demo_engine, auto_investigate=False)
    reset_workspace(db)
    for model in (Event, Alert, Incident):
        assert int(db.scalar(select(func.count()).select_from(model)) or 0) == 0
    assert is_seeded(db) is False
