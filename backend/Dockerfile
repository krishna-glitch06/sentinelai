# syntax=docker/dockerfile:1.7

# ---------------------------------------------------------------------------
# Stage 1 — build the virtualenv with uv (dependencies + project wheel)
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS builder

COPY --from=ghcr.io/astral-sh/uv:0.11.17 /uv /uvx /bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

# Copy the dependency manifest first so dependency layers cache well.
COPY pyproject.toml uv.lock README.md ./
COPY app ./app

# Install runtime dependencies and the project as a regular (non-editable) package.
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable

# ---------------------------------------------------------------------------
# Stage 2 — slim runtime image running as a non-root user
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH" \
    SENTINEL_ENVIRONMENT="production" \
    SENTINEL_DATABASE_URL="sqlite:////app/data/sentinelai.db"

RUN groupadd --system sentinel \
    && useradd --system --gid sentinel --create-home --home-dir /home/sentinel --shell /usr/sbin/nologin sentinel \
    && mkdir -p /app/data \
    && chown -R sentinel:sentinel /app

WORKDIR /app

COPY --from=builder --chown=sentinel:sentinel /app/.venv /app/.venv
COPY --chown=sentinel:sentinel app ./app
COPY --chown=sentinel:sentinel scripts ./scripts

USER sentinel

EXPOSE 8000
VOLUME ["/app/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4).status == 200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
