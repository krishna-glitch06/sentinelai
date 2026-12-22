"""Alert listing, triage status updates and bulk actions."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import get_app_settings, get_db
from app.config import Settings
from app.models import Alert
from app.schemas import (
    AlertBulkResult,
    AlertBulkUpdate,
    AlertListOut,
    AlertOut,
    AlertUpdate,
)
from app.services.correlation import correlate_alerts, recompute_incident
from app.services.serializers import alert_out

router = APIRouter(prefix="/alerts", tags=["alerts"])


def _set_status(db: Session, settings: Settings, alert: Alert, status: str) -> Alert:
    previous = alert.status
    incident_id = alert.incident_id
    alert.status = status
    if status == "false_positive":
        alert.incident_id = None
        db.add(alert)
        db.commit()
        recompute_incident(db, incident_id)
    else:
        db.add(alert)
        db.commit()
        if previous == "false_positive":
            correlate_alerts(db, settings)
    db.expire_all()
    fresh = db.get(Alert, alert.id)
    assert fresh is not None
    return fresh


@router.get("", response_model=AlertListOut)
def list_alerts(
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    category: str | None = Query(default=None),
    source: str | None = Query(default=None),
    incident_id: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=50, ge=1, le=250),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> AlertListOut:
    filters = []
    if severity:
        filters.append(Alert.severity == severity)
    if status:
        filters.append(Alert.status == status)
    if category:
        filters.append(Alert.category == category)
    if source:
        filters.append(Alert.source == source)
    if incident_id:
        filters.append(Alert.incident_id == incident_id)
    if q:
        like = f"%{q.strip()}%"
        filters.append(
            or_(
                Alert.title.ilike(like),
                Alert.description.ilike(like),
                cast(Alert.evidence, String).ilike(like),
            )
        )
    total = int(db.scalar(select(func.count()).select_from(Alert).where(*filters)) or 0)
    rows = db.scalars(
        select(Alert)
        .where(*filters)
        .order_by(Alert.created_at.desc(), Alert.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return AlertListOut(
        items=[alert_out(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post("/bulk", response_model=AlertBulkResult)
def bulk_update_alerts(
    payload: AlertBulkUpdate,
    settings: Settings = Depends(get_app_settings),
    db: Session = Depends(get_db),
) -> AlertBulkResult:
    alerts = list(db.scalars(select(Alert).where(Alert.id.in_(payload.ids))).all())
    found = {alert.id for alert in alerts}
    missing = [alert_id for alert_id in payload.ids if alert_id not in found]
    if missing:
        raise HTTPException(status_code=404, detail=f"Alert(s) not found: {', '.join(missing[:5])}")
    updated: list[Alert] = []
    seen: set[str] = set()
    for alert_id in payload.ids:
        if alert_id in seen:
            continue
        seen.add(alert_id)
        alert = next(item for item in alerts if item.id == alert_id)
        if alert.status == payload.status:
            updated.append(alert)
            continue
        updated.append(_set_status(db, settings, alert, payload.status))
    return AlertBulkResult(updated=len(updated), items=[alert_out(alert) for alert in updated])


@router.get("/{alert_id}", response_model=AlertOut)
def get_alert(alert_id: str, db: Session = Depends(get_db)) -> AlertOut:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert_out(alert)


@router.patch("/{alert_id}", response_model=AlertOut)
def update_alert(
    alert_id: str,
    payload: AlertUpdate,
    settings: Settings = Depends(get_app_settings),
    db: Session = Depends(get_db),
) -> AlertOut:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert_out(_set_status(db, settings, alert, payload.status))
