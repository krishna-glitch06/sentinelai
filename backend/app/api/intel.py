"""Threat-intelligence feed and research endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import get_app_settings, get_db
from app.config import Settings
from app.models import ResearchRecord, ThreatIndicator
from app.schemas import (
    IndicatorListOut,
    IndicatorOut,
    IntelResearchRequest,
    IntelResearchResponse,
    ResearchHistoryItem,
    ResearchHistoryOut,
)
from app.services.threat_intel import research_threat_intel, seed_threat_feed

router = APIRouter(prefix="/intel", tags=["threat-intel"])


@router.get("/indicators", response_model=IndicatorListOut)
def list_indicators(
    indicator_type: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=250),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> IndicatorListOut:
    filters = []
    if indicator_type:
        filters.append(ThreatIndicator.indicator_type == indicator_type.lower())
    if q:
        like = f"%{q.strip()}%"
        filters.append(
            or_(
                ThreatIndicator.value.ilike(like),
                ThreatIndicator.description.ilike(like),
                ThreatIndicator.threat_type.ilike(like),
                ThreatIndicator.source.ilike(like),
            )
        )
    total = int(db.scalar(select(func.count()).select_from(ThreatIndicator).where(*filters)) or 0)
    rows = db.scalars(
        select(ThreatIndicator)
        .where(*filters)
        .order_by(ThreatIndicator.confidence.desc(), ThreatIndicator.value)
        .limit(limit)
        .offset(offset)
    ).all()
    return IndicatorListOut(items=[IndicatorOut.model_validate(row) for row in rows], total=total)


@router.post("/indicators/sync")
def sync_indicators(db: Session = Depends(get_db)) -> dict[str, int]:
    """Re-sync built-in indicators from the bundled feed file."""

    counts = seed_threat_feed(db)
    total = int(db.scalar(select(func.count()).select_from(ThreatIndicator)) or 0)
    return {**counts, "total": total}


@router.post("/research", response_model=IntelResearchResponse)
def research(
    payload: IntelResearchRequest,
    settings: Settings = Depends(get_app_settings),
    db: Session = Depends(get_db),
) -> IntelResearchResponse:
    """Research an IP, domain, URL, hash, CVE or free-text query."""

    result = research_threat_intel(db, payload.query, settings, use_llm=payload.use_llm)
    return IntelResearchResponse(
        query=result["query"],
        verdict=result["verdict"],
        risk_score=int(result["risk_score"]),
        summary=result["summary"],
        observables=result["observables"],
        local_matches=[IndicatorOut.model_validate(item) for item in result["local_matches"]],
        cve_details=list(result["cve_details"]),
        mitre_techniques=list(result["mitre_techniques"]),
        recommendations=list(result["recommendations"]),
        related_alerts=int(result["related_alerts"]),
        related_events=int(result["related_events"]),
        sources=list(result["sources"]),
        llm_used=bool(result["llm_used"]),
        researched_at=result["researched_at"],
    )


@router.get("/research/history", response_model=ResearchHistoryOut)
def research_history(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> ResearchHistoryOut:
    total = int(db.scalar(select(func.count()).select_from(ResearchRecord)) or 0)
    rows = db.scalars(
        select(ResearchRecord).order_by(ResearchRecord.created_at.desc(), ResearchRecord.id).limit(limit)
    ).all()
    items = [
        ResearchHistoryItem(
            id=row.id,
            query=row.query,
            verdict=row.verdict,
            risk_score=row.risk_score,
            created_at=row.created_at,
        )
        for row in rows
    ]
    return ResearchHistoryOut(items=items, total=total)
