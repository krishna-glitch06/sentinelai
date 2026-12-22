"""Standalone report retrieval / Markdown download endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models import Report
from app.schemas import ReportOut
from app.services.serializers import report_out

router = APIRouter(prefix="/reports", tags=["reports"])


def _get_report(db: Session, report_id: str) -> Report:
    report = db.get(Report, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")
    return report


@router.get("/{report_id}", response_model=ReportOut)
def get_report(report_id: str, db: Session = Depends(get_db)) -> ReportOut:
    return report_out(_get_report(db, report_id))


@router.get("/{report_id}/download")
def download_report(report_id: str, db: Session = Depends(get_db)) -> Response:
    report = _get_report(db, report_id)
    filename = f"sentinelai-{report.incident_id}-{report.id}.md"
    return Response(
        content=report.content,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
