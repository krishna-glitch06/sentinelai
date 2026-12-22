"""System / health / overview endpoints."""

from __future__ import annotations

from collections import Counter
from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_app_settings, get_db
from app.config import Settings
from app.core.constants import CATEGORY_META, SEVERITY_ORDER
from app.models import Alert, Event, Incident, Investigation, Report, ThreatIndicator
from app.schemas import HealthOut, MetaOut
from app.services.demo import is_seeded
from app.services.llm import LLMClient
from app.services.serializers import alert_out, incident_summary

router = APIRouter(tags=["system"])

CAPABILITIES = [
    "Log & flow ingestion (syslog, JSON Lines, CSV, Zeek conn.log)",
    "17-feature engineering with 5-minute rolling windows",
    "Supervised attack classification (RandomForest, 8 classes)",
    "Unsupervised anomaly detection (IsolationForest)",
    "Explainable AI (occlusion deltas, z-score deviations, feature importances)",
    "Deterministic detection rules with threat-feed matching",
    "Alert correlation & attack-chain reconstruction (NetworkX)",
    "Threat-intelligence research (local feed, optional NVD CVE lookup, optional LLM)",
    "Autonomous SOC analyst agent with tool-style investigation trace",
    "Incident report generation (Markdown template + optional LLM brief)",
]


@router.get("/health", response_model=HealthOut)
def health(request: Request, db: Session = Depends(get_db)) -> HealthOut:
    settings: Settings = request.app.state.settings
    database = "ok"
    try:
        db.execute(select(1))
    except Exception:  # noqa: BLE001 - health endpoint should always answer
        database = "error"
    return HealthOut(
        status="ok" if database == "ok" else "degraded",
        version=settings.app_version,
        database=database,
        ml_ready=bool(getattr(request.app.state, "ml_ready", False)),
    )


@router.get("/system/meta", response_model=MetaOut)
def system_meta(
    request: Request,
    settings: Settings = Depends(get_app_settings),
    db: Session = Depends(get_db),
) -> MetaOut:
    return MetaOut(
        name=settings.app_name,
        version=settings.app_version,
        environment=settings.environment,
        llm_enabled=LLMClient(settings).enabled,
        nvd_enabled=settings.nvd_enabled,
        auto_seed=settings.auto_seed,
        demo_seeded=is_seeded(db),
        alert_thresholds={
            "ml_classifier": settings.ml_alert_threshold,
            "anomaly": settings.anomaly_alert_threshold,
        },
        capabilities=CAPABILITIES,
    )


def _ordered_counts(counter: dict[str, int], order: list[str]) -> list[dict[str, Any]]:
    items = [{"key": key, "count": counter.get(key, 0)} for key in order]
    extras = [key for key in counter if key not in order]
    for key in sorted(extras):
        items.append({"key": key, "count": counter[key]})
    return items


@router.get("/system/overview")
def system_overview(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Aggregated counts and recent items used by the dashboard."""

    events_total = int(db.scalar(select(func.count()).select_from(Event)) or 0)
    anomalies = int(db.scalar(select(func.count()).select_from(Event).where(Event.is_anomaly.is_(True))) or 0)
    mean_anomaly = db.scalar(select(func.avg(Event.anomaly_score))) or 0.0

    alerts = list(db.scalars(select(Alert)).all())
    alert_by_severity = Counter(alert.severity for alert in alerts)
    alert_by_category = Counter(alert.category for alert in alerts)
    alert_by_source = Counter(alert.source for alert in alerts)
    alert_by_status = Counter(alert.status for alert in alerts)

    incidents = list(db.scalars(select(Incident)).all())
    incident_by_severity = Counter(incident.severity for incident in incidents)
    incident_by_status = Counter(incident.status for incident in incidents)

    reports_total = int(db.scalar(select(func.count()).select_from(Report)) or 0)
    investigations_total = int(db.scalar(select(func.count()).select_from(Investigation)) or 0)
    indicators_total = int(db.scalar(select(func.count()).select_from(ThreatIndicator)) or 0)

    incidents_sorted = sorted(
        incidents,
        key=lambda item: (
            -SEVERITY_ORDER.get(item.severity, 0),
            -float(item.confidence),
            -(item.last_seen.timestamp() if item.last_seen else 0.0),
        ),
    )
    recent_alerts = sorted(alerts, key=lambda item: (item.created_at, item.id), reverse=True)[:6]

    return {
        "events": {
            "total": events_total,
            "anomalies": anomalies,
            "anomaly_rate": round(anomalies / events_total, 4) if events_total else 0.0,
            "mean_anomaly_score": round(float(mean_anomaly), 4),
        },
        "alerts": {
            "total": len(alerts),
            "open": alert_by_status.get("open", 0),
            "by_severity": dict(alert_by_severity),
            "by_category": [
                {
                    "key": item["key"],
                    "label": CATEGORY_META.get(item["key"], {}).get("label", item["key"]),
                    "count": item["count"],
                }
                for item in _ordered_counts(alert_by_category, list(CATEGORY_META.keys()))
                if item["count"] > 0
            ],
            "by_source": [
                {"key": item["key"], "count": item["count"]}
                for item in sorted(
                    ({"key": key, "count": count} for key, count in alert_by_source.items()),
                    key=lambda item: -item["count"],
                )
            ],
            "by_status": dict(alert_by_status),
            "by_severity_ordered": _ordered_counts(alert_by_severity, list(SEVERITY_ORDER.keys())),
        },
        "incidents": {
            "total": len(incidents),
            "active": incident_by_status.get("open", 0) + incident_by_status.get("investigating", 0),
            "by_severity": dict(incident_by_severity),
            "by_status": dict(incident_by_status),
            "recent": [item.model_dump(mode="json") for item in (incident_summary(incident) for incident in incidents_sorted[:5])],
        },
        "artifacts": {
            "reports": reports_total,
            "investigations": investigations_total,
            "threat_indicators": indicators_total,
        },
        "recent_alerts": [item.model_dump(mode="json") for item in (alert_out(alert) for alert in recent_alerts)],
    }
