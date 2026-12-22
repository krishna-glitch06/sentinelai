"""Ingestion + detection pipeline.

``process_content`` is the single entry point used by the API, the demo seeder
and the CLI. It runs:

1. parsing (syslog / JSON Lines / CSV / Zeek)
2. feature engineering (17-feature contract, 5-minute rolling windows)
3. ML inference (RandomForest classifier + IsolationForest anomaly detector)
4. deterministic detection rules + threat-intel feed matching
5. persistence of events and alerts
6. alert correlation into incidents
"""

from __future__ import annotations

import logging
from collections import Counter
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.constants import CATEGORY_META, FEATURE_NAMES, SEVERITY_ORDER
from app.core.utils import new_id, to_iso, utcnow
from app.models import Alert, Event, Incident
from app.services.correlation import correlate_alerts
from app.services.features import compute_features
from app.services.ml.engine import DetectionEngine, get_detection_engine
from app.services.parsers import parse_events
from app.services.rules import AlertDraft, build_entities, evaluate_rules
from app.services.threat_intel import load_indicator_map

logger = logging.getLogger("sentinelai.pipeline")


class IngestError(ValueError):
    """Raised when supplied content cannot be turned into events."""


def _primary_entity(event: dict[str, Any]) -> str:
    return str(event.get("source_ip") or event.get("host") or "unknown")


def _round_features(features: dict[str, float]) -> dict[str, float]:
    return {name: round(float(features.get(name, 0.0)), 4) for name in FEATURE_NAMES}


def _evidence(
    event: dict[str, Any],
    features: dict[str, float],
    result: dict[str, Any],
    reason: str,
) -> dict[str, Any]:
    return {
        "timestamp": to_iso(event["timestamp"]),
        "source_ip": event.get("source_ip"),
        "dest_ip": event.get("dest_ip"),
        "dest_port": event.get("dest_port"),
        "protocol": event.get("protocol"),
        "process": event.get("process"),
        "action": event.get("action"),
        "host": event.get("host"),
        "user": event.get("user"),
        "message": (event.get("message") or "")[:1500],
        "raw": (event.get("raw") or "")[:2000],
        "features": _round_features(features),
        "ml": {
            "predicted_label": result["predicted_label"],
            "classifier_confidence": result["classifier_confidence"],
            "anomaly_score": result["anomaly_score"],
            "is_anomaly": result["is_anomaly"],
            "explanation_summary": result["explanation"].get("summary", ""),
        },
        "reason": reason,
    }


def _ml_context(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "predicted_label": result["predicted_label"],
        "classifier_confidence": result["classifier_confidence"],
        "anomaly_score": result["anomaly_score"],
        "is_anomaly": result["is_anomaly"],
        "summary": result["explanation"].get("summary", ""),
    }


def process_content(
    db: Session,
    settings: Settings,
    *,
    content: str,
    fmt: str = "auto",
    source: str = "manual-upload",
    engine: DetectionEngine | None = None,
) -> dict[str, Any]:
    """Parse, enrich, detect and correlate a blob of logs/flows.

    Returns a dict with ORM objects and stats ready for serialisation. Raises
    :class:`IngestError` when no events can be extracted.
    """

    if not content or not content.strip():
        raise IngestError("No log content supplied.")
    resolved_engine = engine or get_detection_engine()
    reference = utcnow()
    try:
        parsed = parse_events(content, fmt=fmt, reference=reference)
    except ValueError as exc:
        raise IngestError(str(exc)) from exc

    events: list[dict[str, Any]] = parsed["events"]
    if not events:
        raise IngestError(
            "No parsable events were found. Supply syslog, JSON Lines, CSV or Zeek conn.log content."
        )

    features_list = compute_features(events)
    results = resolved_engine.analyze(features_list)
    batch_id = new_id("bat")
    now = utcnow()

    # ------------------------------------------------------------------ events
    event_rows: list[Event] = []
    for event, features, result in zip(events, features_list, results, strict=True):
        event_rows.append(
            Event(
                batch_id=batch_id,
                timestamp=event["timestamp"],
                source_type=event.get("source_type") or "generic",
                host=event.get("host"),
                user=event.get("user"),
                source_ip=event.get("source_ip"),
                dest_ip=event.get("dest_ip"),
                dest_port=event.get("dest_port"),
                protocol=event.get("protocol"),
                process=event.get("process"),
                action=event.get("action"),
                bytes_in=float(event.get("bytes_in") or 0.0),
                bytes_out=float(event.get("bytes_out") or 0.0),
                duration_sec=float(event.get("duration_sec") or 0.0),
                message=event.get("message") or "",
                raw=event.get("raw") or "",
                severity_hint=event.get("severity_hint"),
                features=_round_features(features),
                anomaly_score=float(result["anomaly_score"]),
                is_anomaly=bool(result["is_anomaly"]),
                predicted_label=str(result["predicted_label"]),
                classifier_confidence=float(result["classifier_confidence"]),
                explanation=result["explanation"],
                created_at=now,
            )
        )
    db.add_all(event_rows)
    db.flush()

    # ------------------------------------------------------------------ alerts
    indicator_map = load_indicator_map(db)
    drafts: list[AlertDraft] = evaluate_rules(events, features_list, indicator_map)
    alerts: list[Alert] = []
    covered: set[tuple[str, str]] = set()
    rule_event_categories: set[tuple[int, str]] = set()

    for draft in drafts:
        event = events[draft.event_index]
        features = features_list[draft.event_index]
        result = results[draft.event_index]
        rule_event_categories.add((draft.event_index, draft.category))
        alerts.append(
            Alert(
                event_id=event_rows[draft.event_index].id,
                title=draft.title,
                description=draft.description,
                severity=draft.severity,
                category=draft.category,
                confidence=round(float(draft.confidence), 4),
                tactic=draft.tactic,
                technique_id=draft.technique_id,
                technique_name=draft.technique_name,
                stage_order=draft.stage_order,
                source=draft.source,
                entities=build_entities(event),
                evidence=_evidence(event, features, result, draft.reason),
                explanation={
                    **draft.explanation,
                    "reason": draft.reason,
                    "rule": True,
                    "ml_context": _ml_context(result),
                },
                created_at=now,
            )
        )

    for index, (event, features, result, row) in enumerate(
        zip(events, features_list, results, event_rows, strict=True)
    ):
        label = str(result["predicted_label"])
        confidence = float(result["classifier_confidence"])
        anomaly_score = float(result["anomaly_score"])
        entity = _primary_entity(event)

        # --- supervised classifier alert --------------------------------
        if label != "benign" and label in CATEGORY_META and confidence >= settings.ml_alert_threshold:
            key = (label, entity)
            if (index, label) not in rule_event_categories and key not in covered:
                covered.add(key)
                meta = CATEGORY_META[label]
                severity = str(meta["base_severity"])
                if severity == "medium" and confidence >= 0.9:
                    severity = "high"
                reason = f"classifier predicted {label} with {confidence:.0%} confidence (threshold {settings.ml_alert_threshold:.0%})"
                alerts.append(
                    Alert(
                        event_id=row.id,
                        title=f"ML detection: {meta['label']} from {entity}",
                        description=result["explanation"].get("summary", ""),
                        severity=severity,
                        category=label,
                        confidence=round(confidence, 4),
                        tactic=str(meta["tactic"]),
                        technique_id=str(meta["technique_id"]) or None,
                        technique_name=str(meta["technique_name"]) or None,
                        stage_order=int(meta["stage_order"]),
                        source="ml_classifier",
                        entities=build_entities(event),
                        evidence=_evidence(event, features, result, reason),
                        explanation={**result["explanation"], "reason": reason, "rule": False},
                        created_at=now,
                    )
                )

        # --- unsupervised anomaly alert ---------------------------------
        if (
            result["is_anomaly"]
            and label == "benign"
            and anomaly_score >= settings.anomaly_alert_threshold
            and ("__anomaly__", entity) not in covered
        ):
            covered.add(("__anomaly__", entity))
            reason = (
                f"IsolationForest anomaly score {anomaly_score:.2f} >= "
                f"{settings.anomaly_alert_threshold:.2f} with no known attack signature"
            )
            alerts.append(
                Alert(
                    event_id=row.id,
                    title=f"Unclassified anomaly from {entity}",
                    description=result["explanation"].get("summary", ""),
                    severity="medium" if anomaly_score < 0.93 else "high",
                    category="anomalous_activity",
                    confidence=round(anomaly_score, 4),
                    tactic="Anomaly",
                    technique_id=None,
                    technique_name=None,
                    stage_order=0,
                    source="anomaly_model",
                    entities=build_entities(event),
                    evidence=_evidence(event, features, result, reason),
                    explanation={**result["explanation"], "reason": reason, "rule": False},
                    created_at=now,
                )
            )

    if alerts:
        db.add_all(alerts)
    db.commit()

    # ------------------------------------------------------------ correlation
    outcome = correlate_alerts(db, settings)

    # Refresh alerts/incidents from the database after correlation updates.
    event_ids = [row.id for row in event_rows]
    alert_rows = list(
        db.scalars(
            select(Alert).where(Alert.event_id.in_(event_ids)).order_by(Alert.created_at, Alert.id)
        ).all()
    )
    incident_ids = sorted({alert.incident_id for alert in alert_rows if alert.incident_id})
    incidents: list[Incident] = []
    if incident_ids:
        incidents = list(db.scalars(select(Incident).where(Incident.id.in_(incident_ids))).all())
        incidents.sort(key=lambda item: (-SEVERITY_ORDER.get(item.severity, 0), -item.confidence, item.id))

    stats = {
        "lines_received": int(parsed["lines_received"]),
        "events_parsed": len(events),
        "lines_skipped": int(parsed["lines_skipped"]),
        "alerts_created": len(alert_rows),
        "incidents_created": int(outcome["incidents_created"]),
        "incidents_updated": int(outcome["incidents_updated"]),
        "anomalies_detected": int(sum(1 for result in results if result["is_anomaly"])),
        "by_category": dict(Counter(alert.category for alert in alert_rows)),
        "by_predicted_label": dict(Counter(str(result["predicted_label"]) for result in results)),
    }
    message = (
        f"Parsed {len(events)} event(s) from {parsed['format']} content; "
        f"raised {len(alert_rows)} alert(s) and touched {outcome['incidents_created'] + outcome['incidents_updated']} incident(s)."
    )
    if outcome["incidents_updated"]:
        message += f" Updated {outcome['incidents_updated']} existing incident(s)."
    logger.info(
        "batch=%s format=%s events=%d alerts=%d incidents_created=%d incidents_updated=%d",
        batch_id,
        parsed["format"],
        len(events),
        len(alert_rows),
        outcome["incidents_created"],
        outcome["incidents_updated"],
    )
    return {
        "batch_id": batch_id,
        "format": parsed["format"],
        "source": source,
        "message": message,
        "stats": stats,
        "events": event_rows,
        "alerts": alert_rows,
        "incident_ids": incident_ids,
        "incidents": incidents,
    }
