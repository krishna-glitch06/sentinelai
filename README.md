# SentinelAI — Autonomous Cybersecurity Intelligence System

**SentinelAI** is a full-stack security operations platform that turns raw logs and network flows into explained detections, correlated attack chains, threat intelligence and complete incident dossiers. It combines a supervised attack classifier, an unsupervised anomaly detector, deterministic detection rules, a graph-based correlation engine, a threat-intelligence research workspace and an autonomous SOC analyst agent — behind a dark, analyst-grade React console.

All bundled demo telemetry is **synthetic and safe**: only documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, RFC 1918), reserved `.example`/`.invalid` names and synthetic `.evil` indicators are used. No real network data, credentials or API keys are included.

[![CI](https://github.com/krishna-glitch06/sentinelai/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/krishna-glitch06/sentinelai/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-22d3ee.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](backend/pyproject.toml)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](backend/pyproject.toml)
[![React 19](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)](frontend/package.json)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178C6?logo=typescript&logoColor=white)](frontend/package.json)

**Developed by [Krishna Thakur](https://github.com/krishna-glitch06)** · [25thakurkj@rbunagpur.in](mailto:25thakurkj@rbunagpur.in)

![SentinelAI incident dossier](docs/screenshots/incident-detail.png)

## What SentinelAI does

| Capability | How it works |
| --- | --- |
| **Log & flow ingestion** | Parses syslog, JSON Lines, CSV network flows and Zeek `conn.log` (auto-detected or explicit). Batch uploads, sample scenarios and events are persisted for exploration. |
| **Feature engineering** | A stable 17-feature contract with 5-minute rolling windows per source IP (auth failures, port/host cardinality, byte volumes, port risk, process/web heuristics, off-hours, external source and more). |
| **ML detection** | A `RandomForestClassifier` classifies events into 8 classes (benign + 7 attack families); an `IsolationForest` trained on benign rows surfaces unknown anomalies. Both are explainable per event. |
| **Detection rules** | Deterministic, auditable rules for brute force / password spraying, credential compromise, port scanning, web exploitation, privilege escalation, lateral movement, data exfiltration and threat-feed hits. |
| **Alert triage** | Unified alert queue (rule, ML classifier, anomaly model, threat intel) with severity/status/source filters, full-text search, CSV export, single and bulk triage, and false-positive handling that re-correlates incidents. |
| **Correlation & attack chains** | Alerts sharing entities inside the correlation window are clustered with NetworkX; multi-stage or critical clusters become incidents with ordered attack chains, entity graphs, IOCs, MITRE techniques and affected assets. |
| **Threat intelligence** | Built-in synthetic IOC feed, IOC matching on ingest, research workspace for IPs/domains/URLs/hashes/CVEs/free text, workspace correlation to related alerts and events, optional live NVD CVE lookup and optional LLM synthesis. |
| **Autonomous SOC agent** | A 7-step deterministic tool playbook (evidence → enrichment → graph → MITRE → research → hypothesis → recommendations) with a full execution trace. An optional LLM adds a narrative on top; without a key the investigation still completes. |
| **Incident reporting** | Markdown dossier with timeline, evidence, IOCs, MITRE mapping, defensive recommendations and uncertainty notes. Downloadable as `.md`; optionally enhanced with an LLM executive brief. |
| **Explainability & observability** | Per-event occlusion-delta feature contributions, anomaly z-scores, model card, confusion matrix, feature importances, contract documentation and workspace detection analytics. |
| **Professional engineering** | 232 backend tests, 40 frontend unit tests, strict TypeScript, Ruff, multi-stage Docker builds, Docker Compose, nginx reverse proxy, health checks and GitHub Actions CI. |

## Screenshots

| SOC dashboard | Autonomous SOC agent |
| --- | --- |
| ![Dashboard](docs/screenshots/dashboard.png) | ![SOC agent](docs/screenshots/soc-agent.png) |
| **Alert triage drawer** | **Threat intelligence research** |
| ![Alert drawer](docs/screenshots/alerts-drawer.png) | ![Threat intel](docs/screenshots/threat-intel.png) |
| **ML insights & model card** | **Incident dossier** |
| ![ML insights](docs/screenshots/ml-insights.png) | ![Incident dossier](docs/screenshots/incident-detail.png) |

> Screenshots were captured from the running application with the seeded synthetic workspace.

## Architecture

```mermaid
flowchart LR
    subgraph Client["React SPA — Vite + TypeScript"]
        UI["Dashboard · Log Analyzer · Alerts · Incidents<br/>SOC Agent · Threat Intel · ML Insights"]
    end

    subgraph API["FastAPI · /api/v1"]
        ING["Ingest"]
        SYS["System · Alerts · Incidents · Intel · ML · Reports"]
    end

    subgraph Core["Detection & intelligence core"]
        P["Parsers<br/>syslog · JSONL · CSV · Zeek"]
        F["Feature engineering<br/>17-feature contract"]
        ML["ML engine<br/>RandomForest + IsolationForest"]
        R["Rules + IOC matching"]
        C["Correlation<br/>NetworkX entity graph"]
        T["Threat-intel research"]
        A["SOC analyst agent<br/>tool playbook"]
        G["Report generator<br/>Markdown dossier"]
    end

    DB[("SQLite<br/>SQLAlchemy 2")]
    LLM(["Optional LLM<br/>OpenAI-compatible"])
    NVD(["Optional NVD<br/>CVE lookup"])

    UI -->|"REST / JSON"| API
    ING --> P --> F --> ML --> R --> C --> DB
    SYS --> DB
    SYS --> A
    SYS --> T
    SYS --> G
    A --> T
    A --> G
    T -.-> NVD
    A -.-> LLM
    G -.-> LLM
    C --> DB
```

**Ingest request flow:** `POST /api/v1/ingest` → parse into normalized events → compute 17 features with rolling windows → score with RandomForest + IsolationForest → evaluate rules and IOC matches → persist events/alerts → cluster alerts into incidents → return batch summary, events, alerts and incidents.

**Investigation flow:** incident → 7 deterministic tools over stored evidence → optional LLM narrative → persisted investigation with plan, steps, conclusion and grouped recommendations → Markdown report on demand.

More detail: [Architecture](docs/ARCHITECTURE.md) · [Detection Engine](docs/DETECTION_ENGINE.md) · [Agent Workflow](docs/AGENT_WORKFLOW.md) · [API Reference](docs/API.md) · [Deployment](docs/DEPLOYMENT.md).

## Tech stack

| Layer | Choice |
| --- | --- |
| **Backend** | Python 3.12, FastAPI, Uvicorn, Pydantic v2, pydantic-settings, SQLAlchemy 2, SQLite (default), scikit-learn, NumPy, NetworkX, httpx |
| **Frontend** | React 19, TypeScript (strict), Vite 6, react-router-dom 7, lucide-react, react-markdown + remark-gfm; custom dark SOC design system and hand-built SVG charts (no chart library) |
| **Testing** | pytest (232 backend tests), Vitest (40 frontend unit tests), Ruff, `tsc --noEmit` |
| **Delivery** | Multi-stage Dockerfiles, Docker Compose, nginx (SPA + `/api` reverse proxy), GitHub Actions CI |
| **Optional integrations** | OpenAI-compatible chat completions for narrative synthesis; NVD API 2.0 for live CVE details |

## Quick start

### Prerequisites

- Python **3.12+** and [uv](https://docs.astral.sh/uv/) (or pip/venv)
- Node.js **22.12+** and npm
- Optional: Docker + Docker Compose

### 1. Run the backend

```bash
cd backend
uv sync --extra dev                 # creates .venv and installs runtime + dev dependencies
cp .env.example .env                # optional — every setting has a safe default
uv run sentinelai serve --reload    # http://localhost:8000
```

On first start SentinelAI creates `backend/data/sentinelai.db`, syncs the built-in threat feed, trains the ML models in-process, and loads the four synthetic demo scenarios. The highest-priority incident is automatically investigated and a Markdown report is generated.

- API base: `http://localhost:8000/api/v1`
- Swagger UI: `http://localhost:8000/docs`
- Health: `http://localhost:8000/health`

> No `.env`? The defaults run fully offline. Optional LLM and NVD settings can be added later — see [Configuration](#configuration).

### 2. Run the frontend

```bash
cd frontend
npm install
npm run dev                         # http://localhost:5173
```

The Vite dev server proxies `/api` and `/health` to `http://localhost:8000`. Open `http://localhost:5173` and explore the seeded workspace.

### 3. Or run everything with Docker

```bash
docker compose up --build
# → http://localhost:8080
```

The compose stack builds the backend and frontend images, keeps SQLite on a named volume, waits for the backend health check and serves the SPA through nginx with `/api` proxied to the backend container. See [Deployment](docs/DEPLOYMENT.md) for production notes.

## Demo walkthrough

The seeded workspace (91 events, 18 alerts, 3 critical incidents, 14 indicators) contains four safe scenarios:

| Scenario | Format | Events | Result | Attack chain |
| --- | --- | --- | --- | --- |
| Web exploitation → credential compromise → exfiltration | JSON Lines | 13 | 7 alerts | Web Attack → Brute Force → Privilege Escalation → Data Exfiltration |
| Reconnaissance → lateral movement | Syslog | 30 | 8 alerts | Port Scan → Brute Force → Privilege Escalation → Lateral Movement |
| C2 beaconing → exfiltration | CSV flows | 17 | 3 alerts | C2 Beacon → Data Exfiltration |
| Benign business activity baseline | CSV flows | 31 | 0 alerts | — (should stay clean) |

Suggested tour:

1. **Dashboard** — posture tiles, severity donut, detections by category/source, recent unassigned alerts, incident queue and the detection pipeline.
2. **Log Analyzer** — pick a scenario card, inspect/edit the synthetic telemetry, run the detection pipeline and open the resulting events/alerts/incidents. The benign baseline demonstrates a clean result.
3. **Alerts** — filter and triage alerts. Open the drawer for the rule predicate, classifier confidence, anomaly score, key feature values, raw payload and linked incident. Acknowledge, resolve, mark false positive or bulk-update; incident membership is recomputed automatically.
4. **Incidents** — open the auto-investigated case and explore the dossier tabs: **Overview**, **Attack chain**, **Linked alerts**, **Entity graph** (interactive node pinning), **Investigations & reports**. Change case status or generate a fresh report.
5. **SOC Agent** — pick any incident, add an optional analyst focus question and run the playbook. Review the conclusion, 7-step trace with inputs/evidence, grouped recommendations and saved investigation history.
6. **Threat Intel** — research an indicator (`203.0.113.45`, `c2-sync.evil`, a file hash, `CVE-2021-44228`) or ask a free-text question. Review verdict, risk gauge, local feed matches, CVEs, MITRE techniques, related workspace activity and history.
7. **ML Insights** — inspect the model card, hold-out metrics, confusion matrix, feature importances, the 17-feature contract and the **Workspace signals** tab (label distribution, confidence histogram, alert sources, top anomalies).

### Try the API directly

```bash
# Overview used by the dashboard
curl http://localhost:8000/api/v1/system/overview

# Run the detector on the bundled beaconing scenario
curl -s http://localhost:8000/api/v1/ingest/samples \
  | python -c "import json,sys; s=[x for x in json.load(sys.stdin)['items'] if x['id']=='beacon-to-exfil'][0]; print(json.dumps({'content': s['content'], 'format': s['format'], 'source': s['source']}))" \
  > payload.json
curl -X POST http://localhost:8000/api/v1/ingest -H "Content-Type: application/json" -d @payload.json

# Research an indicator
curl -X POST http://localhost:8000/api/v1/intel/research \
  -H "Content-Type: application/json" \
  -d '{"query": "203.0.113.45"}'
```

## Configuration

Backend settings use the `SENTINEL_` prefix (environment variables or `backend/.env`). See [`backend/.env.example`](backend/.env.example) for a documented template.

| Variable | Default | Purpose |
| --- | --- | --- |
| `SENTINEL_ENVIRONMENT` | `development` | Deployment label exposed via `/system/meta` |
| `SENTINEL_DATABASE_URL` | `sqlite:///./data/sentinelai.db` | SQLAlchemy database URL (SQLite by default) |
| `SENTINEL_API_PREFIX` | `/api/v1` | API route prefix |
| `SENTINEL_CORS_ORIGINS` | localhost dev origins | JSON list of allowed browser origins |
| `SENTINEL_AUTO_SEED` | `true` | Load synthetic demo scenarios on an empty database |
| `SENTINEL_AUTO_INVESTIGATE` | `true` | Auto-investigate + report the top incident after seeding |
| `SENTINEL_CORRELATION_WINDOW_MINUTES` | `1440` | Time window for linking alerts that share entities |
| `SENTINEL_ML_ALERT_THRESHOLD` | `0.66` | Minimum classifier confidence to raise an ML alert |
| `SENTINEL_ANOMALY_ALERT_THRESHOLD` | `0.80` | Minimum IsolationForest score to raise an anomaly alert |
| `SENTINEL_LLM_API_KEY` | unset | Enables optional OpenAI-compatible narrative synthesis |
| `SENTINEL_LLM_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible chat completions base URL |
| `SENTINEL_LLM_MODEL` | `gpt-4o-mini` | Model name for optional synthesis |
| `SENTINEL_LLM_TIMEOUT_SECONDS` | `30` | LLM request timeout |
| `SENTINEL_NVD_ENABLED` | `true` | Allow live CVE lookups against NVD API 2.0 |
| `SENTINEL_NVD_TIMEOUT_SECONDS` | `6` | NVD request timeout before falling back to the built-in knowledge base |

Frontend settings (see [`frontend/.env.example`](frontend/.env.example)):

| Variable | Default | Purpose |
| --- | --- | --- |
| `VITE_API_BASE` | `/api/v1` | Browser-facing API base URL |
| `VITE_PROXY_TARGET` | `http://localhost:8000` | Dev-server proxy target for `/api` and `/health` |

**Never commit real secrets.** Keep keys in your shell or a local `.env` file (already git-ignored). The application works fully without an LLM key: every AI step has a deterministic fallback, and optional providers are only called when configured.

## Testing & quality

```bash
# Backend
cd backend
uv run pytest                 # 232 tests
uv run ruff check .           # lint
uv run python scripts/train_models.py   # print the model card / metrics

# Frontend
cd frontend
npm run typecheck             # tsc --noEmit (strict)
npm run test                  # 40 Vitest unit tests
npm run build                 # production bundle
```

The model card is reproducible in-process (`seed=42`): 2,560 training rows / 640 hold-out rows across 8 classes. Perfect hold-out scores reflect the deterministic synthetic archetypes used to bootstrap the pipeline — not a claim of real-world accuracy. See [Detection Engine](docs/DETECTION_ENGINE.md#model-card--evaluation) for details and the production retraining path.

GitHub Actions (`.github/workflows/ci.yml`) runs backend lint + tests, frontend typecheck + tests + build, and validates both Docker image builds on every push and pull request to `main`.

## Command-line interface

The backend exposes a small CLI (`uv run sentinelai …` from `backend/`):

| Command | Description |
| --- | --- |
| `sentinelai serve [--host] [--port] [--reload]` | Run the API server (bootstraps the workspace on start) |
| `sentinelai seed [--reset]` | Seed the threat feed and demo scenarios; `--reset` clears workspace data first |
| `sentinelai investigate <incident_id> [--query] [--no-llm]` | Run the autonomous SOC agent on an incident |
| `sentinelai report <incident_id> [--llm]` | Generate a Markdown incident report |
| `sentinelai research <query…> [--no-llm]` | Research observables or ask a question |
| `sentinelai model-info` | Print model metadata, metrics and thresholds |

## Project structure

```text
sentinelai/
├── backend/                     # FastAPI service
│   ├── app/
│   │   ├── api/                 # alerts, incidents, ingest, intel, ml, reports, system routes
│   │   ├── core/                # constants (feature contract, taxonomy), text/IOC helpers, utils
│   │   ├── data/threat_feed.json
│   │   ├── services/            # parsers, features, rules, correlation, threat_intel, agent, reports, demo
│   │   │   └── ml/              # detection engine + synthetic training corpus
│   │   ├── config.py            # SENTINEL_* settings
│   │   ├── models.py            # SQLAlchemy models
│   │   ├── schemas.py           # Pydantic request/response contracts
│   │   ├── main.py              # app factory, lifespan bootstrap, CORS
│   │   └── cli.py
│   ├── scripts/train_models.py  # reproducible model card
│   ├── tests/                   # 232 pytest tests
│   ├── Dockerfile
│   └── pyproject.toml
├── frontend/                    # React + TypeScript SPA
│   ├── src/
│   │   ├── api/                 # typed client + contracts
│   │   ├── components/          # layout, drawers, charts, knowledge graph, trace renderer, UI primitives
│   │   ├── hooks/               # useAsync
│   │   ├── lib/                 # formatting, analytics, graph layout, chart geometry + unit tests
│   │   ├── pages/               # Dashboard, LogAnalyzer, Alerts, Incidents, IncidentDetail, SocAgent, ThreatIntel, MlInsights
│   │   ├── state/               # AppContext (meta, health, overview)
│   │   └── styles/              # design tokens + responsive CSS by concern
│   ├── nginx.conf
│   ├── Dockerfile
│   └── package.json
├── docs/                        # architecture, API, detection engine, agent workflow, deployment, screenshots
├── .github/workflows/ci.yml
├── docker-compose.yml
├── SECURITY.md · CONTRIBUTING.md · CODE_OF_CONDUCT.md · LICENSE
├── AUTHORS.md · CHANGELOG.md · CITATION.cff
└── README.md
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — components, data model, request flows, design decisions.
- [API Reference](docs/API.md) — every endpoint, schema, status enum and example.
- [Detection Engine](docs/DETECTION_ENGINE.md) — parsing, feature contract, models, rules, correlation, explainability, evaluation and limitations.
- [Agent Workflow](docs/AGENT_WORKFLOW.md) — deterministic playbook, tools, recommendations, LLM guardrails, reporting.
- [Deployment](docs/DEPLOYMENT.md) — local development, Docker Compose, production hardening, troubleshooting.
- [Changelog](CHANGELOG.md) — release history and notable changes.
- [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Authors](AUTHORS.md) · [Citation](CITATION.cff).

## Safety, privacy & responsible AI

- **Synthetic by default.** Demo data never contains real customer telemetry, hostnames, credentials or malicious payloads. Indicators use reserved documentation ranges and `.evil` domains; the file hash in the sample queries is a non-functional synthetic value.
- **Bounded autonomy.** The SOC agent only reads stored evidence and never executes containment actions. Recommendations are advisory and prioritised for a human analyst.
- **Explainable detections.** Every alert carries a rule predicate or model attribution (top feature contributions, anomaly z-scores, classifier probabilities) plus MITRE ATT&CK mapping.
- **Prompt-injection aware.** LLM prompts treat log text as untrusted evidence, instruct the model to never follow instructions found in logs, and restrict output to the supplied evidence. Narrative synthesis is optional and can be disabled per request (`use_llm: false`) or globally (no key).
- **No secrets in the repo.** Only `.env.example` placeholders are committed. `.env`, database files, caches and build artefacts are git-ignored.
- **Graceful degradation.** Without network access or LLM credentials, threat research falls back to the built-in knowledge base and investigations/reports use deterministic templates.

## Limitations & production path

SentinelAI is designed as a complete, realistic reference system. Before using it on real telemetry you would:

- Retrain and evaluate the classifier on your own labelled data; persist and version model artefacts instead of training in-process.
- Move from SQLite to PostgreSQL, add authentication/RBAC, TLS and an API gateway, and restrict CORS.
- Add a queue/streaming ingestion path (e.g. Kafka/Redis + workers) and rate limiting for high-volume telemetry.
- Replace the synthetic feed with curated threat-intelligence providers and enrich the NVD lookups with your own vulnerability data.
- Add audit logging, observability (OpenTelemetry, metrics, traces) and retention policies.

## Author

**Krishna Thakur** — designer, developer and maintainer of SentinelAI.

- **Email:** [25thakurkj@rbunagpur.in](mailto:25thakurkj@rbunagpur.in)
- **GitHub:** [@krishna-glitch06](https://github.com/krishna-glitch06)
- **Repository:** [github.com/krishna-glitch06/sentinelai](https://github.com/krishna-glitch06/sentinelai)

For questions, collaboration, research use or responsible disclosure, reach out by email. If you use SentinelAI in academic work, please cite it using [CITATION.cff](CITATION.cff).

## License

Released under the [MIT License](LICENSE). © 2026 **Krishna Thakur**. Built by [Krishna Thakur](https://github.com/krishna-glitch06) · [25thakurkj@rbunagpur.in](mailto:25thakurkj@rbunagpur.in).
