# SentinelAI Backend

FastAPI service powering SentinelAI's ingestion, ML detection, correlation,
threat-intelligence research, autonomous SOC investigations and reporting.
Developed by [Krishna Thakur](mailto:25thakurkj@rbunagpur.in).

See the [root README](../README.md) for the full project overview, and
[`docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md) for the system design.

## Quick start

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --extra dev
cp .env.example .env          # optional — all settings have safe defaults
uv run sentinelai serve --reload
```

- API base: `http://localhost:8000/api/v1`
- Swagger UI: `http://localhost:8000/docs`
- Health: `http://localhost:8000/health`

On first start the app creates `data/sentinelai.db`, syncs the synthetic threat
feed, trains the ML models in-process, loads the four demo scenarios, then
investigates the highest-priority incident and generates its report.

## Commands

```bash
uv run pytest -q                     # run the 232 tests
uv run ruff check .                  # lint
uv run python scripts/train_models.py  # print the model card (--json for machine-readable output)
uv run sentinelai seed --reset       # reset to a pristine demo workspace
uv run sentinelai investigate <incident_id> [--query "..."] [--no-llm]
uv run sentinelai report <incident_id> [--llm]
uv run sentinelai research "203.0.113.45"
uv run sentinelai model-info
```

## Layout

| Path | Purpose |
| --- | --- |
| `app/api/` | FastAPI routers: system, ingest, alerts, incidents, reports, intel, ml |
| `app/services/` | Parsers, features, rules, ML engine, correlation, threat intel, agent, reports, demo seeding |
| `app/data/threat_feed.json` | Built-in synthetic threat-intelligence feed (14 indicators) |
| `app/core/` | Feature contract, taxonomy, IOC/text helpers, utilities |
| `app/models.py`, `schemas.py` | SQLAlchemy models and Pydantic contracts |
| `app/cli.py` | `sentinelai` command-line interface |
| `scripts/train_models.py` | Reproducible training / evaluation model card |
| `tests/` | 232 pytest tests covering parsers, features, ML, rules, correlation, intel, agent, reports and API |

## Configuration

All settings use the `SENTINEL_` prefix and can be set as environment variables
or in `backend/.env`. See [`.env.example`](.env.example) and the
[configuration reference](../docs/DEPLOYMENT.md#5-configuration-reference).
No real credentials are included; the optional LLM and NVD integrations are
disabled or fall back deterministically when unavailable.

## Documentation

- [Architecture](../docs/ARCHITECTURE.md)
- [API Reference](../docs/API.md)
- [Detection Engine](../docs/DETECTION_ENGINE.md)
- [Agent Workflow & Reporting](../docs/AGENT_WORKFLOW.md)
- [Deployment Guide](../docs/DEPLOYMENT.md)

## Author

**Krishna Thakur** · [25thakurkj@rbunagpur.in](mailto:25thakurkj@rbunagpur.in) ·
[@krishna-glitch06](https://github.com/krishna-glitch06)
