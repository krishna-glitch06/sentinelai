"""Bootstrap helpers: seed the threat feed and (optionally) demo scenarios."""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy.orm import Session

from app.config import Settings
from app.services.demo import is_seeded, seed_demo
from app.services.ml.engine import DetectionEngine, get_detection_engine
from app.services.threat_intel import seed_threat_feed

logger = logging.getLogger("sentinelai.seed")


def bootstrap_database(
    db: Session,
    settings: Settings,
    *,
    engine: DetectionEngine | None = None,
) -> dict[str, Any]:
    """Seed the built-in threat feed and demo scenarios on first startup.

    * The threat feed is upserted on every startup (cheap, keeps built-in indicators current).
    * Demo scenarios are only ingested when ``SENTINEL_AUTO_SEED`` is true and the workspace
      has no events yet. When ``SENTINEL_AUTO_INVESTIGATE`` is true the top incident is
      investigated and a Markdown report generated automatically.
    """

    feed = seed_threat_feed(db)
    result: dict[str, Any] = {"feed": feed, "demo": None}
    if not settings.auto_seed:
        return result
    if is_seeded(db):
        return result
    detection_engine = engine or get_detection_engine()
    demo = seed_demo(
        db,
        settings,
        engine=detection_engine,
        auto_investigate=settings.auto_investigate,
    )
    result["demo"] = demo
    logger.info("Demo workspace seeded: %s", [sample["id"] for sample in demo.get("samples", [])])
    return result
