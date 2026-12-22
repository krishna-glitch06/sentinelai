"""FastAPI application factory for SentinelAI.

Run with::

    uvicorn app.main:app --reload --app-dir backend

On first startup the lifespan handler creates the database schema, syncs the
built-in threat feed, trains the ML models and (when ``SENTINEL_AUTO_SEED`` is
enabled) loads the synthetic demo scenarios, auto-investigates the top incident
and generates its Markdown report.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.api import alerts, incidents, ingest, intel, ml, reports, system
from app.config import Settings, get_settings
from app.database import Base, build_engine, build_session_factory, ensure_sqlite_directory
from app.schemas import HealthOut
from app.services.ml.engine import DetectionEngine, get_detection_engine
from app.services.seed import bootstrap_database

logger = logging.getLogger("sentinelai")

API_DESCRIPTION = """
**SentinelAI — Autonomous Cybersecurity Intelligence System**

Ingest logs and network flows, detect threats with explainable ML and rules, correlate
alerts into multi-stage incidents, enrich indicators with threat intelligence, run an
autonomous SOC analyst agent and export Markdown incident reports.

All bundled demo data is synthetic and uses documentation-only IP ranges and reserved
domains.
"""


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build a configured FastAPI application (useful for tests and custom deployments)."""

    resolved_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        ensure_sqlite_directory(resolved_settings.database_url)
        engine = build_engine(resolved_settings.database_url)
        Base.metadata.create_all(bind=engine)
        app.state.engine = engine
        app.state.session_factory = build_session_factory(engine)
        app.state.settings = resolved_settings
        app.state.ml_ready = False
        app.state.demo_result = None
        app.state.detection_engine = None

        db = app.state.session_factory()
        try:
            detection_engine: DetectionEngine = get_detection_engine()
            app.state.detection_engine = detection_engine
            app.state.ml_ready = True
            app.state.demo_result = bootstrap_database(db, resolved_settings, engine=detection_engine)
        finally:
            db.close()
        try:
            yield
        finally:
            engine.dispose()

    app = FastAPI(
        title="SentinelAI API",
        version=resolved_settings.app_version,
        description=API_DESCRIPTION,
        contact={
            "name": "Krishna Thakur",
            "email": "25thakurkj@rbunagpur.in",
            "url": "https://github.com/krishna-glitch06",
        },
        license_info={"name": "MIT", "url": "https://opensource.org/licenses/MIT"},
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    for router in (system.router, ingest.router, alerts.router, incidents.router, reports.router, intel.router, ml.router):
        app.include_router(router, prefix=resolved_settings.api_prefix)

    @app.get("/", include_in_schema=False)
    def root() -> dict[str, Any]:
        return {
            "name": resolved_settings.app_name,
            "version": resolved_settings.app_version,
            "api": resolved_settings.api_prefix,
            "docs": "/docs",
            "health": "/health",
        }

    @app.get("/health", response_model=HealthOut, include_in_schema=False)
    def health_alias(request: Request) -> HealthOut:
        current: Settings = request.app.state.settings
        return HealthOut(
            status="ok",
            version=current.app_version,
            database="ok",
            ml_ready=bool(getattr(request.app.state, "ml_ready", False)),
        )

    return app


app = create_app()
