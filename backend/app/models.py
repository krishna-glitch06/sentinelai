"""SQLAlchemy ORM models for SentinelAI."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.utils import new_id, utcnow
from app.database import Base


class Event(Base):
    """A normalized log or network-flow event."""

    __tablename__ = "events"

    id: Mapped[str] = mapped_column(String(40), primary_key=True, default=lambda: new_id("evt"))
    batch_id: Mapped[str] = mapped_column(String(40), index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, index=True)
    source_type: Mapped[str] = mapped_column(String(32), default="generic")
    host: Mapped[str | None] = mapped_column(String(128), index=True)
    user: Mapped[str | None] = mapped_column(String(128), index=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), index=True)
    dest_ip: Mapped[str | None] = mapped_column(String(64), index=True)
    dest_port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str | None] = mapped_column(String(32))
    process: Mapped[str | None] = mapped_column(String(128))
    action: Mapped[str | None] = mapped_column(String(64), index=True)
    bytes_in: Mapped[float] = mapped_column(Float, default=0.0)
    bytes_out: Mapped[float] = mapped_column(Float, default=0.0)
    duration_sec: Mapped[float] = mapped_column(Float, default=0.0)
    message: Mapped[str] = mapped_column(Text, default="")
    raw: Mapped[str] = mapped_column(Text, default="")
    severity_hint: Mapped[str | None] = mapped_column(String(16))
    features: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    anomaly_score: Mapped[float] = mapped_column(Float, default=0.0)
    is_anomaly: Mapped[bool] = mapped_column(Boolean, default=False)
    predicted_label: Mapped[str] = mapped_column(String(48), default="benign")
    classifier_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    explanation: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    alerts: Mapped[list[Alert]] = relationship(back_populates="event", cascade="all, delete-orphan")


class Incident(Base):
    """A correlated multi-stage security incident."""

    __tablename__ = "incidents"

    id: Mapped[str] = mapped_column(String(40), primary_key=True, default=lambda: new_id("inc"))
    title: Mapped[str] = mapped_column(String(255))
    summary: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16), default="medium", index=True)
    status: Mapped[str] = mapped_column(String(24), default="open", index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    attack_chain: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    mitre_techniques: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    iocs: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    affected_assets: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    alerts: Mapped[list[Alert]] = relationship(back_populates="incident")
    reports: Mapped[list[Report]] = relationship(
        back_populates="incident", cascade="all, delete-orphan", order_by="Report.created_at.desc()"
    )
    investigations: Mapped[list[Investigation]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="Investigation.created_at.desc()",
    )


class Alert(Base):
    """A detection produced by a rule, the ML classifier or the anomaly model."""

    __tablename__ = "alerts"

    id: Mapped[str] = mapped_column(String(40), primary_key=True, default=lambda: new_id("alt"))
    event_id: Mapped[str | None] = mapped_column(ForeignKey("events.id", ondelete="SET NULL"), nullable=True, index=True)
    incident_id: Mapped[str | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16), default="medium", index=True)
    category: Mapped[str] = mapped_column(String(48), default="anomalous_activity", index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    tactic: Mapped[str] = mapped_column(String(64), default="")
    technique_id: Mapped[str | None] = mapped_column(String(16), nullable=True)
    technique_name: Mapped[str | None] = mapped_column(String(160), nullable=True)
    stage_order: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(24), default="open", index=True)
    source: Mapped[str] = mapped_column(String(24), default="rule")
    entities: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    explanation: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    event: Mapped[Event | None] = relationship(back_populates="alerts")
    incident: Mapped[Incident | None] = relationship(back_populates="alerts")


class Investigation(Base):
    """An autonomous SOC analyst investigation run."""

    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String(40), primary_key=True, default=lambda: new_id("inv"))
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    query: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="completed")
    plan: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    steps: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    conclusion: Mapped[str] = mapped_column(Text, default="")
    recommendations: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    llm_used: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    incident: Mapped[Incident] = relationship(back_populates="investigations")


class Report(Base):
    """A persisted incident report (Markdown)."""

    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(String(40), primary_key=True, default=lambda: new_id("rep"))
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(255))
    format: Mapped[str] = mapped_column(String(16), default="markdown")
    content: Mapped[str] = mapped_column(Text, default="")
    generated_by: Mapped[str] = mapped_column(String(24), default="template")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    incident: Mapped[Incident] = relationship(back_populates="reports")


class ThreatIndicator(Base):
    """A threat-intelligence indicator (IOC)."""

    __tablename__ = "threat_indicators"
    __table_args__ = (UniqueConstraint("indicator_type", "value", name="uq_indicator_type_value"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True, default=lambda: new_id("ioc"))
    indicator_type: Mapped[str] = mapped_column(String(16), index=True)
    value: Mapped[str] = mapped_column(String(512), index=True)
    threat_type: Mapped[str] = mapped_column(String(64), default="unknown")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    source: Mapped[str] = mapped_column(String(128), default="SentinelAI Synthetic Feed")
    description: Mapped[str] = mapped_column(Text, default="")
    tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ResearchRecord(Base):
    """History of threat-intelligence research queries."""

    __tablename__ = "research_records"

    id: Mapped[str] = mapped_column(String(40), primary_key=True, default=lambda: new_id("res"))
    query: Mapped[str] = mapped_column(String(512))
    verdict: Mapped[str] = mapped_column(String(24), default="unknown")
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    result: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
