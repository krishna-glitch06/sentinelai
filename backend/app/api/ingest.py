"""Ingestion, sample scenarios, event explorer and batch history endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import get_app_settings, get_db
from app.config import Settings
from app.core.utils import to_iso
from app.models import Alert, Event
from app.schemas import (
    EventListOut,
    EventOut,
    IngestRequest,
    IngestResponse,
    SampleListOut,
    SampleScenario,
)
from app.services.demo import build_samples
from app.services.pipeline import IngestError, process_content
from app.services.serializers import ingest_response

router = APIRouter(prefix="/ingest", tags=["ingest"])


@router.post("", response_model=IngestResponse)
def ingest_content(
    payload: IngestRequest,
    settings: Settings = Depends(get_app_settings),
    db: Session = Depends(get_db),
) -> IngestResponse:
    """Parse, enrich, detect and correlate raw logs or network flows."""

    try:
        result = process_content(
            db,
            settings,
            content=payload.content,
            fmt=payload.format,
            source=payload.source.strip() or "manual-upload",
        )
    except IngestError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return ingest_response(result)


@router.get("/samples", response_model=SampleListOut)
def list_samples() -> SampleListOut:
    """Built-in synthetic scenarios (safe, documentation-range data)."""

    samples = [SampleScenario(**sample) for sample in build_samples()]
    return SampleListOut(items=samples)


@router.get("/events", response_model=EventListOut)
def list_events(
    batch_id: str | None = Query(default=None),
    source_type: str | None = Query(default=None),
    predicted_label: str | None = Query(default=None),
    is_anomaly: bool | None = Query(default=None),
    q: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=50, ge=1, le=250),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> EventListOut:
    filters = []
    if batch_id:
        filters.append(Event.batch_id == batch_id)
    if source_type:
        filters.append(Event.source_type == source_type)
    if predicted_label:
        filters.append(Event.predicted_label == predicted_label)
    if is_anomaly is not None:
        filters.append(Event.is_anomaly.is_(is_anomaly))
    if q:
        like = f"%{q.strip()}%"
        filters.append(
            or_(
                Event.message.ilike(like),
                Event.raw.ilike(like),
                Event.host.ilike(like),
                Event.user.ilike(like),
                Event.source_ip.ilike(like),
                Event.dest_ip.ilike(like),
                Event.process.ilike(like),
            )
        )
    total = int(db.scalar(select(func.count()).select_from(Event).where(*filters)) or 0)
    rows = db.scalars(
        select(Event)
        .where(*filters)
        .order_by(Event.timestamp.desc(), Event.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return EventListOut(
        items=[EventOut.model_validate(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/batches")
def list_batches(
    limit: int = Query(default=30, ge=1, le=100),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Summarise ingested batches, newest first."""

    rows = db.execute(
        select(
            Event.batch_id,
            func.count(Event.id),
            func.min(Event.timestamp),
            func.max(Event.timestamp),
            func.sum(case((Event.is_anomaly.is_(True), 1), else_=0)),
        )
        .group_by(Event.batch_id)
        .order_by(func.max(Event.timestamp).desc())
        .limit(limit)
    ).all()
    alert_rows = db.execute(
        select(Event.batch_id, func.count(Alert.id))
        .join(Alert, Alert.event_id == Event.id)
        .group_by(Event.batch_id)
    ).all()
    alerts_by_batch = {batch_id: int(count) for batch_id, count in alert_rows}
    incident_rows = db.execute(
        select(Event.batch_id, Alert.incident_id)
        .join(Alert, Alert.event_id == Event.id)
        .where(Alert.incident_id.is_not(None))
        .group_by(Event.batch_id, Alert.incident_id)
    ).all()
    incidents_by_batch: dict[str, list[str]] = {}
    for batch_id, incident_id in incident_rows:
        incidents_by_batch.setdefault(batch_id, []).append(incident_id)
    items = [
        {
            "batch_id": batch_id,
            "event_count": int(event_count),
            "first_seen": to_iso(first_seen),
            "last_seen": to_iso(last_seen),
            "anomalies": int(anomalies or 0),
            "alerts": alerts_by_batch.get(batch_id, 0),
            "incident_ids": sorted(incidents_by_batch.get(batch_id, [])),
        }
        for batch_id, event_count, first_seen, last_seen, anomalies in rows
    ]
    return {"items": items, "total": len(items)}


@router.get("/events/{event_id}", response_model=EventOut)
def get_event(event_id: str, db: Session = Depends(get_db)) -> EventOut:
    event = db.get(Event, event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Event not found")
    return EventOut.model_validate(event)
