"""Shared pytest fixtures for the SentinelAI backend test suite."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from app.config import Settings
from app.database import Base, build_engine, build_session_factory
from app.services.ml.engine import DetectionEngine, get_detection_engine
from app.services.threat_intel import seed_threat_feed


@pytest.fixture(scope="session")
def engine() -> DetectionEngine:
    """The default deterministic detection engine (trained once per test session)."""

    get_detection_engine.cache_clear()
    return get_detection_engine()


@pytest.fixture
def settings(tmp_path) -> Settings:
    """Isolated settings: temporary SQLite file, no external calls, no auto-seeding."""

    database_path = (tmp_path / "sentinelai-test.db").as_posix()
    return Settings(
        _env_file=None,
        environment="test",
        database_url=f"sqlite:///{database_path}",
        auto_seed=False,
        auto_investigate=False,
        nvd_enabled=False,
        llm_api_key=None,
    )


@pytest.fixture
def db(settings: Settings) -> Iterator[Session]:
    database_engine = build_engine(settings.database_url)
    Base.metadata.create_all(database_engine)
    session = build_session_factory(database_engine)()
    seed_threat_feed(session)
    try:
        yield session
    finally:
        session.close()
        database_engine.dispose()


@pytest.fixture
def client(settings: Settings, engine: DetectionEngine) -> Iterator[object]:
    """FastAPI test client against an empty (non auto-seeded) workspace."""

    from fastapi.testclient import TestClient

    from app.main import create_app

    with TestClient(create_app(settings)) as test_client:
        yield test_client


@pytest.fixture
def seeded_client(tmp_path: Path) -> Iterator[object]:
    """FastAPI test client whose startup auto-seeds the four demo scenarios."""

    from fastapi.testclient import TestClient

    from app.main import create_app

    database_path = (tmp_path / "sentinelai-seeded.db").as_posix()
    seeded_settings = Settings(
        _env_file=None,
        environment="test",
        database_url=f"sqlite:///{database_path}",
        auto_seed=True,
        auto_investigate=True,
        nvd_enabled=False,
        llm_api_key=None,
    )
    with TestClient(create_app(seeded_settings)) as test_client:
        yield test_client
