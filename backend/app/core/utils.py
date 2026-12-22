"""Small shared helpers (IDs, UTC time, ISO formatting)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime


def utcnow() -> datetime:
    """Return the current UTC time as a naive datetime (stored consistently in SQLite)."""

    return datetime.now(UTC).replace(tzinfo=None)


def new_id(prefix: str) -> str:
    """Generate a short, prefixed, URL-safe identifier."""

    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def to_iso(value: datetime | None) -> str | None:
    """Serialize a naive-UTC datetime as ISO-8601 with an explicit ``Z`` suffix."""

    if value is None:
        return None
    if value.tzinfo is not None:
        value = value.astimezone(UTC).replace(tzinfo=None)
    return value.isoformat(timespec="seconds") + "Z"
