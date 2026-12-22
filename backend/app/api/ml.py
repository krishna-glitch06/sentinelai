"""ML model introspection and detection analytics endpoints."""

from __future__ import annotations

from collections import Counter
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_app_settings, get_db
from app.config import Settings
from app.core.constants import CATEGORY_META
from app.models import Alert, Event
from app.schemas import EventOut
from app.services.ml.engine import get_detection_engine

router = APIRouter(prefix="/ml", tags=["ml"])


@router.get("/model")
def model_info(settings: Settings = Depends(get_app_settings)) -> dict[str, Any]:
    """Model cards, metrics, confusion matrix, feature importances and thresholds."""

    info = get_detection_engine().model_info()
    info["thresholds"] = {
        "ml_classifier": settings.ml_alert_threshold,
        "anomaly": settings.anomaly_alert_threshold,
    }
    info["feature_contract"] = [
        {**item, "importance": get_detection_engine().feature_importances_.get(item["name"], 0.0)}
        for item in info["feature_contract"]
    ]
    return info


@router.get("/insights")
def ml_insights(
    settings: Settings = Depends(get_app_settings),
    db: Session = Depends(get_db),
    top: int = Query(default=5, ge=1, le=20),
) -> dict[str, Any]:
    """Runtime detection analytics computed from persisted events and alerts."""

    events_total = int(db.scalar(select(func.count()).select_from(Event)) or 0)
    anomalies = int(db.scalar(select(func.count()).select_from(Event).where(Event.is_anomaly.is_(True))) or 0)
    mean_score = db.scalar(select(func.avg(Event.anomaly_score))) or 0.0
    max_score = db.scalar(select(func.max(Event.anomaly_score))) or 0.0

    predicted_rows = db.execute(
        select(Event.predicted_label, func.count(Event.id)).group_by(Event.predicted_label)
    ).all()
    predicted = sorted(
        ({"label": label, "count": int(count)} for label, count in predicted_rows),
        key=lambda item: -item["count"],
    )

    alert_rows = list(db.scalars(select(Alert)).all())
    alert_by_category = Counter(alert.category for alert in alert_rows)
    alert_by_source = Counter(alert.source for alert in alert_rows)
    alert_by_severity = Counter(alert.severity for alert in alert_rows)

    top_anomalies = db.scalars(
        select(Event).where(Event.is_anomaly.is_(True)).order_by(Event.anomaly_score.desc()).limit(top)
    ).all()
    top_anomaly_items = []
    for event in top_anomalies:
        explanation = event.explanation or {}
        top_anomaly_items.append(
            {
                "event": EventOut.model_validate(event).model_dump(mode="json"),
                "top_features": (explanation.get("top_features") or [])[:4],
                "summary": explanation.get("summary", ""),
            }
        )

    confidence_buckets = Counter()
    for alert in alert_rows:
        bucket = min(9, max(0, int(float(alert.confidence) * 10)))
        confidence_buckets[bucket] += 1

    return {
        "events_total": events_total,
        "anomalies": anomalies,
        "anomaly_rate": round(anomalies / events_total, 4) if events_total else 0.0,
        "mean_anomaly_score": round(float(mean_score), 4),
        "max_anomaly_score": round(float(max_score), 4),
        "predicted_distribution": predicted,
        "alerts_by_category": [
            {
                "category": category,
                "label": CATEGORY_META.get(category, {}).get("label", category),
                "count": count,
            }
            for category, count in alert_by_category.most_common()
        ],
        "alerts_by_source": [
            {"source": source, "count": count} for source, count in alert_by_source.most_common()
        ],
        "alerts_by_severity": dict(alert_by_severity),
        "alerts_total": len(alert_rows),
        "alert_confidence_histogram": [
            {"bucket": f"{bucket * 10}-{bucket * 10 + 10}%", "count": confidence_buckets.get(bucket, 0)}
            for bucket in range(10)
        ],
        "top_anomalies": top_anomaly_items,
        "thresholds": {
            "ml_classifier": settings.ml_alert_threshold,
            "anomaly": settings.anomaly_alert_threshold,
        },
    }
