"""Pydantic request / response schemas (also drive the OpenAPI docs)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["open", "acknowledged", "resolved", "false_positive"]
IncidentStatus = Literal["open", "investigating", "contained", "resolved"]
IngestFormat = Literal["auto", "syslog", "json", "csv", "zeek"]


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------------------------------------------------------------------------
# Events & alerts
# ---------------------------------------------------------------------------
class EventOut(ORMModel):
    id: str
    batch_id: str
    timestamp: datetime
    source_type: str
    host: str | None = None
    user: str | None = None
    source_ip: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    protocol: str | None = None
    process: str | None = None
    action: str | None = None
    bytes_in: float = 0
    bytes_out: float = 0
    duration_sec: float = 0
    message: str = ""
    raw: str = ""
    severity_hint: str | None = None
    features: dict[str, Any] = Field(default_factory=dict)
    anomaly_score: float = 0
    is_anomaly: bool = False
    predicted_label: str = "benign"
    classifier_confidence: float = 0
    explanation: dict[str, Any] = Field(default_factory=dict)


class EventListOut(BaseModel):
    items: list[EventOut]
    total: int
    limit: int
    offset: int


class AlertOut(ORMModel):
    id: str
    event_id: str | None = None
    incident_id: str | None = None
    title: str
    description: str = ""
    severity: str
    category: str
    confidence: float
    tactic: str = ""
    technique_id: str | None = None
    technique_name: str | None = None
    stage_order: int = 0
    status: str
    source: str
    entities: dict[str, Any] = Field(default_factory=dict)
    evidence: dict[str, Any] = Field(default_factory=dict)
    explanation: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class AlertListOut(BaseModel):
    items: list[AlertOut]
    total: int
    limit: int
    offset: int


class AlertUpdate(BaseModel):
    status: AlertStatus


class AlertBulkUpdate(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=200)
    status: AlertStatus


class AlertBulkResult(BaseModel):
    updated: int
    items: list[AlertOut]


# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------
class ReportSummaryOut(ORMModel):
    id: str
    incident_id: str
    title: str
    format: str
    generated_by: str
    created_at: datetime


class ReportOut(ReportSummaryOut):
    content: str


class InvestigationSummaryOut(ORMModel):
    id: str
    incident_id: str
    query: str | None = None
    status: str
    conclusion: str = ""
    duration_ms: int = 0
    llm_used: bool = False
    created_at: datetime


class InvestigationOut(InvestigationSummaryOut):
    plan: list[dict[str, Any]] = Field(default_factory=list)
    steps: list[dict[str, Any]] = Field(default_factory=list)
    recommendations: list[dict[str, Any]] = Field(default_factory=list)


class IncidentSummaryOut(ORMModel):
    id: str
    title: str
    summary: str
    severity: str
    status: str
    confidence: float
    categories: list[str] = Field(default_factory=list)
    alert_count: int = 0
    mitre_techniques: list[dict[str, Any]] = Field(default_factory=list)
    iocs: list[dict[str, Any]] = Field(default_factory=list)
    affected_assets: dict[str, Any] = Field(default_factory=dict)
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    updated_at: datetime


class IncidentDetailOut(IncidentSummaryOut):
    attack_chain: list[dict[str, Any]] = Field(default_factory=list)
    alerts: list[AlertOut] = Field(default_factory=list)
    graph: dict[str, Any] = Field(default_factory=lambda: {"nodes": [], "edges": []})
    reports: list[ReportSummaryOut] = Field(default_factory=list)
    investigations: list[InvestigationSummaryOut] = Field(default_factory=list)


class IncidentUpdate(BaseModel):
    status: IncidentStatus


class IncidentListOut(BaseModel):
    items: list[IncidentSummaryOut]
    total: int


# ---------------------------------------------------------------------------
# Ingest
# ---------------------------------------------------------------------------
class IngestRequest(BaseModel):
    content: str = Field(min_length=1, max_length=2_000_000, description="Raw log / flow content")
    source: str = Field(default="manual-upload", max_length=80)
    format: IngestFormat = "auto"


class IngestStats(BaseModel):
    lines_received: int
    events_parsed: int
    lines_skipped: int
    alerts_created: int
    incidents_created: int
    incidents_updated: int
    anomalies_detected: int
    by_category: dict[str, int] = Field(default_factory=dict)
    by_predicted_label: dict[str, int] = Field(default_factory=dict)


class IngestResponse(BaseModel):
    batch_id: str
    format: str
    source: str
    message: str
    stats: IngestStats
    events: list[EventOut]
    alerts: list[AlertOut]
    incident_ids: list[str]
    incidents: list[IncidentSummaryOut]


class SampleScenario(BaseModel):
    id: str
    title: str
    subtitle: str
    description: str
    format: str
    source: str
    event_count_hint: str
    highlights: list[str]
    content: str


class SampleListOut(BaseModel):
    items: list[SampleScenario]


# ---------------------------------------------------------------------------
# Threat intelligence
# ---------------------------------------------------------------------------
class IndicatorOut(ORMModel):
    id: str
    indicator_type: str
    value: str
    threat_type: str
    confidence: int
    source: str
    description: str
    tags: list[str]
    first_seen: datetime
    last_seen: datetime


class IndicatorListOut(BaseModel):
    items: list[IndicatorOut]
    total: int


class IntelResearchRequest(BaseModel):
    query: str = Field(min_length=2, max_length=1000, description="IP, domain, hash, URL, CVE ID or free-text query")
    use_llm: bool = True


class IntelResearchResponse(BaseModel):
    query: str
    verdict: str
    risk_score: int
    summary: str
    observables: dict[str, list[str]]
    local_matches: list[IndicatorOut] = Field(default_factory=list)
    cve_details: list[dict[str, Any]] = Field(default_factory=list)
    mitre_techniques: list[dict[str, Any]] = Field(default_factory=list)
    recommendations: list[dict[str, Any]] = Field(default_factory=list)
    related_alerts: int = 0
    related_events: int = 0
    sources: list[str] = Field(default_factory=list)
    llm_used: bool = False
    researched_at: datetime


class ResearchHistoryItem(BaseModel):
    id: str
    query: str
    verdict: str
    risk_score: int
    created_at: datetime


class ResearchHistoryOut(BaseModel):
    items: list[ResearchHistoryItem]
    total: int


# ---------------------------------------------------------------------------
# Agent / reports
# ---------------------------------------------------------------------------
class InvestigationRequest(BaseModel):
    query: str | None = Field(default=None, max_length=1000)
    use_llm: bool = True


class ReportRequest(BaseModel):
    use_llm: bool = True


# ---------------------------------------------------------------------------
# System
# ---------------------------------------------------------------------------
class HealthOut(BaseModel):
    status: str
    version: str
    database: str
    ml_ready: bool


class MetaOut(BaseModel):
    name: str
    version: str
    environment: str
    llm_enabled: bool
    nvd_enabled: bool
    auto_seed: bool
    demo_seeded: bool
    alert_thresholds: dict[str, float]
    capabilities: list[str]
