"""Incident listing, detail, triage, autonomous investigation and reporting."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import get_app_settings, get_db
from app.config import Settings
from app.core.constants import SEVERITY_ORDER
from app.core.utils import utcnow
from app.models import Incident, Investigation, Report
from app.schemas import (
    IncidentDetailOut,
    IncidentListOut,
    IncidentSummaryOut,
    IncidentUpdate,
    InvestigationOut,
    InvestigationRequest,
    ReportOut,
    ReportRequest,
    ReportSummaryOut,
)
from app.services.agent import run_investigation
from app.services.reports import generate_report
from app.services.serializers import (
    incident_detail,
    incident_summary,
    investigation_out,
    report_out,
    report_summary,
)

router = APIRouter(prefix="/incidents", tags=["incidents"])


def _get_incident(db: Session, incident_id: str) -> Incident:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@router.get("", response_model=IncidentListOut)
def list_incidents(
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> IncidentListOut:
    filters = []
    if severity:
        filters.append(Incident.severity == severity)
    if status:
        filters.append(Incident.status == status)
    if q:
        like = f"%{q.strip()}%"
        filters.append(or_(Incident.title.ilike(like), Incident.summary.ilike(like)))
    severity_rank = case(SEVERITY_ORDER, value=Incident.severity, else_=0)
    total = int(db.scalar(select(func.count()).select_from(Incident).where(*filters)) or 0)
    rows = db.scalars(
        select(Incident)
        .where(*filters)
        .order_by(severity_rank.desc(), Incident.last_seen.desc(), Incident.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return IncidentListOut(items=[incident_summary(row) for row in rows], total=total)


@router.get("/{incident_id}", response_model=IncidentDetailOut)
def get_incident(incident_id: str, db: Session = Depends(get_db)) -> IncidentDetailOut:
    incident = _get_incident(db, incident_id)
    db.expire_all()
    incident = _get_incident(db, incident_id)
    return incident_detail(db, incident)


@router.patch("/{incident_id}", response_model=IncidentSummaryOut)
def update_incident(
    incident_id: str,
    payload: IncidentUpdate,
    db: Session = Depends(get_db),
) -> IncidentSummaryOut:
    incident = _get_incident(db, incident_id)
    incident.status = payload.status
    incident.updated_at = utcnow()
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident_summary(incident)


@router.post("/{incident_id}/investigate", response_model=InvestigationOut)
def investigate_incident(
    incident_id: str,
    payload: InvestigationRequest | None = None,
    settings: Settings = Depends(get_app_settings),
    db: Session = Depends(get_db),
) -> InvestigationOut:
    """Run the autonomous SOC analyst playbook on an incident."""

    incident = _get_incident(db, incident_id)
    request = payload or InvestigationRequest()
    try:
        investigation = run_investigation(
            db,
            settings,
            incident,
            query=request.query,
            use_llm=request.use_llm,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    db.expire_all()
    fresh = db.get(Investigation, investigation.id)
    assert fresh is not None
    return investigation_out(fresh)


@router.get("/{incident_id}/investigations", response_model=list[InvestigationOut])
def list_investigations(incident_id: str, db: Session = Depends(get_db)) -> list[InvestigationOut]:
    _get_incident(db, incident_id)
    rows = db.scalars(
        select(Investigation)
        .where(Investigation.incident_id == incident_id)
        .order_by(Investigation.created_at.desc(), Investigation.id)
    ).all()
    return [investigation_out(row) for row in rows]


@router.post("/{incident_id}/report", response_model=ReportOut)
def create_report(
    incident_id: str,
    payload: ReportRequest | None = None,
    settings: Settings = Depends(get_app_settings),
    db: Session = Depends(get_db),
) -> ReportOut:
    """Generate a Markdown incident report from the latest investigation and evidence."""

    incident = _get_incident(db, incident_id)
    request = payload or ReportRequest()
    report = generate_report(db, settings, incident, use_llm=request.use_llm)
    return report_out(report)


@router.get("/{incident_id}/reports", response_model=list[ReportSummaryOut])
def list_reports(incident_id: str, db: Session = Depends(get_db)) -> list[ReportSummaryOut]:
    _get_incident(db, incident_id)
    rows = db.scalars(
        select(Report)
        .where(Report.incident_id == incident_id)
        .order_by(Report.created_at.desc(), Report.id)
    ).all()
    return [report_summary(row) for row in rows]
