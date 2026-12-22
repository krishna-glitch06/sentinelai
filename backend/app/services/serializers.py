"""Conversion helpers between ORM objects and API schemas."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Incident, Investigation, Report
from app.schemas import (
    AlertOut,
    IncidentDetailOut,
    IncidentSummaryOut,
    InvestigationOut,
    InvestigationSummaryOut,
    ReportOut,
    ReportSummaryOut,
)
from app.services.correlation import (
    alert_time,
    build_incident_graph,
    incident_alert_count,
    incident_categories,
)


def alert_out(alert: Alert) -> AlertOut:
    return AlertOut.model_validate(alert)


def incident_summary(incident: Incident) -> IncidentSummaryOut:
    return IncidentSummaryOut(
        id=incident.id,
        title=incident.title,
        summary=incident.summary,
        severity=incident.severity,
        status=incident.status,
        confidence=incident.confidence,
        categories=incident_categories(incident),
        alert_count=incident_alert_count(incident),
        mitre_techniques=list(incident.mitre_techniques or []),
        iocs=list(incident.iocs or []),
        affected_assets=dict(incident.affected_assets or {}),
        first_seen=incident.first_seen,
        last_seen=incident.last_seen,
        created_at=incident.created_at,
        updated_at=incident.updated_at,
    )


def investigation_summary(investigation: Investigation) -> InvestigationSummaryOut:
    return InvestigationSummaryOut(
        id=investigation.id,
        incident_id=investigation.incident_id,
        query=investigation.query,
        status=investigation.status,
        conclusion=investigation.conclusion,
        duration_ms=investigation.duration_ms,
        llm_used=investigation.llm_used,
        created_at=investigation.created_at,
    )


def investigation_out(investigation: Investigation) -> InvestigationOut:
    return InvestigationOut(
        id=investigation.id,
        incident_id=investigation.incident_id,
        query=investigation.query,
        status=investigation.status,
        conclusion=investigation.conclusion,
        duration_ms=investigation.duration_ms,
        llm_used=investigation.llm_used,
        created_at=investigation.created_at,
        plan=list(investigation.plan or []),
        steps=list(investigation.steps or []),
        recommendations=list(investigation.recommendations or []),
    )


def report_summary(report: Report) -> ReportSummaryOut:
    return ReportSummaryOut(
        id=report.id,
        incident_id=report.incident_id,
        title=report.title,
        format=report.format,
        generated_by=report.generated_by,
        created_at=report.created_at,
    )


def report_out(report: Report) -> ReportOut:
    return ReportOut(
        id=report.id,
        incident_id=report.incident_id,
        title=report.title,
        format=report.format,
        generated_by=report.generated_by,
        created_at=report.created_at,
        content=report.content,
    )


def load_incident_alerts(db: Session, incident_id: str) -> list[Alert]:
    alerts = list(
        db.scalars(select(Alert).where(Alert.incident_id == incident_id).order_by(Alert.created_at, Alert.id)).all()
    )
    return sorted(alerts, key=lambda alert: (alert_time(alert), alert.created_at, alert.id))


def incident_detail(db: Session, incident: Incident) -> IncidentDetailOut:
    alerts = load_incident_alerts(db, incident.id)
    reports = list(
        db.scalars(
            select(Report).where(Report.incident_id == incident.id).order_by(Report.created_at.desc(), Report.id)
        ).all()
    )
    investigations = list(
        db.scalars(
            select(Investigation)
            .where(Investigation.incident_id == incident.id)
            .order_by(Investigation.created_at.desc(), Investigation.id)
        ).all()
    )
    summary = incident_summary(incident).model_dump()
    return IncidentDetailOut(
        **summary,
        attack_chain=list(incident.attack_chain or []),
        alerts=[alert_out(alert) for alert in alerts],
        graph=build_incident_graph(alerts),
        reports=[report_summary(report) for report in reports],
        investigations=[investigation_summary(investigation) for investigation in investigations],
    )


def ingest_response(result: dict[str, Any]) -> Any:
    """Build an ``IngestResponse`` from the pipeline result dict."""

    from app.schemas import IngestResponse, IngestStats

    return IngestResponse(
        batch_id=result["batch_id"],
        format=result["format"],
        source=result["source"],
        message=result["message"],
        stats=IngestStats(**result["stats"]),
        events=[_event_out(event) for event in result["events"]],
        alerts=[alert_out(alert) for alert in result["alerts"]],
        incident_ids=result["incident_ids"],
        incidents=[incident_summary(incident) for incident in result["incidents"]],
    )


def _event_out(event: Any) -> Any:
    from app.schemas import EventOut

    return EventOut.model_validate(event)
