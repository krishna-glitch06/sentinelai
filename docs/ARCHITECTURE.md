# Architecture

> Part of SentinelAI — developed by **Krishna Thakur** · [25thakurkj@rbunagpur.in](mailto:25thakurkj@rbunagpur.in)

SentinelAI is a monorepo with a FastAPI backend that owns all detection, correlation and intelligence logic, and a React single-page console that visualises and operates on it. Everything runs offline with safe defaults; optional LLM and NVD integrations are additive and never required.

## 1. System context

```mermaid
flowchart LR
    Analyst(["SOC analyst<br/>(browser)"])

    subgraph FE["frontend/ — React 19 + TypeScript + Vite"]
        SPA["Pages · drawers · charts · knowledge graph"]
        CLIENT["api/client.ts<br/>typed fetch client"]
        SPA --> CLIENT
    end

    subgraph BE["backend/ — FastAPI + SQLAlchemy 2"]
        ROUTES["app/api/*<br/>system · ingest · alerts · incidents · reports · intel · ml"]
        PIPE["services/pipeline.py"]
        PARSERS["parsers.py"]
        FEATURES["features.py"]
        ML["ml/engine.py<br/>RandomForest + IsolationForest"]
        RULES["rules.py + threat_intel matching"]
        CORR["correlation.py<br/>NetworkX"]
        AGENT["agent.py<br/>7-tool SOC playbook"]
        REPORTS["reports.py<br/>Markdown generator"]
        INTEL["threat_intel.py<br/>feed + research"]
        KNOW["knowledge.py<br/>MITRE + recommendations"]

        ROUTES --> PIPE
        ROUTES --> AGENT
        ROUTES --> REPORTS
        ROUTES --> INTEL
        ROUTES --> ML
        PIPE --> PARSERS --> FEATURES --> ML --> RULES --> CORR
        AGENT --> CORR
        AGENT --> INTEL
        AGENT --> KNOW
        AGENT --> REPORTS
        REPORTS --> KNOW
    end

    DB[("SQLite / SQLAlchemy<br/>backend/data/sentinelai.db")]
    LLM(["Optional OpenAI-compatible LLM"])
    NVD(["Optional NVD API 2.0"])

    Analyst --> SPA
    CLIENT -->|"/api/v1/*"| ROUTES
    ROUTES --> DB
    CORR --> DB
    INTEL --> DB
    AGENT --> DB
    REPORTS --> DB
    AGENT -.->|"narrative only"| LLM
    INTEL -.->|"CVE details"| NVD
    INTEL -.->|"assessment"| LLM
```

**Deployment shapes**

| Shape | Frontend | API | Notes |
| --- | --- | --- | --- |
| Local development | Vite dev server `:5173` | Uvicorn `:8000` | Vite proxies `/api` and `/health` to the backend. |
| Docker Compose | nginx `:8080` serving the built SPA | `backend:8000` (internal) | nginx proxies `/api` and `/health` to the backend container. SQLite lives on a named volume. |
| Bare production | Any static host / CDN | Any ASGI host | Set `VITE_API_BASE` (or proxy same-origin) and restrict `SENTINEL_CORS_ORIGINS`. |

## 2. Backend architecture

The backend is a layered FastAPI application rooted at `backend/app/`.

```text
app/
├── main.py            create_app(): CORS, routers, lifespan bootstrap
├── config.py          Settings (SENTINEL_* env prefix, pydantic-settings)
├── database.py        engine, session factory, SQLite directory helper
├── models.py          SQLAlchemy 2 ORM models
├── schemas.py         Pydantic v2 request/response contracts (drive OpenAPI)
├── cli.py             sentinelai serve | seed | investigate | report | research | model-info
├── api/               HTTP layer — validation, auth-less CRUD, serialization
│   ├── deps.py        get_db / get_app_settings from app.state
│   └── system.py ingest.py alerts.py incidents.py reports.py intel.py ml.py
├── core/
│   ├── constants.py   17-feature contract, attack taxonomy, MITRE map, port risk, severities
│   ├── text.py        IOC extraction, IP classification (public/private/RFC 5737)
│   └── utils.py       new_id(prefix), utcnow(), to_iso()
├── services/          business logic, independent of HTTP
│   ├── parsers.py     syslog / JSON Lines / CSV / Zeek → normalized events
│   ├── features.py    17 features with 5-minute rolling windows
│   ├── rules.py       deterministic rules + threat-feed hits → AlertDraft
│   ├── correlation.py entity graph → incidents, attack chain, MITRE, IOCs, graph
│   ├── pipeline.py    process_content(): the single ingest entry point
│   ├── serializers.py ORM → Pydantic conversions + evidence loaders
│   ├── agent.py       autonomous investigation playbook
│   ├── reports.py     11-section Markdown report + optional AI brief
│   ├── threat_intel.py feed, IOC matching, NVD lookup, research workspace
│   ├── knowledge.py   MITRE technique catalog + defensive recommendation playbooks
│   ├── llm.py         optional OpenAI-compatible chat client (graceful failure)
│   ├── demo.py        four synthetic scenarios + workspace seeding/reset
│   ├── seed.py        startup bootstrap (schema → feed → models → demo)
│   └── ml/
│       ├── synthetic.py reproducible synthetic training corpus (seed=42)
│       └── engine.py    DetectionEngine: fit, analyse, explain, model card
└── data/threat_feed.json   14 synthetic indicators shipped with the repo
```

**Rules of the codebase**

- Services never import from `app.api`. The HTTP layer only validates input, calls a service and serialises the result.
- `process_content()` is the only ingest path — used by `POST /ingest`, the demo seeder and the CLI.
- Every response shape is declared in `schemas.py` (or built from the same serializers in `services/serializers.py`), so `/docs` and the frontend contracts stay in sync.
- All timestamps are stored and returned as naive UTC (`to_iso` appends `Z` in JSON). The frontend formats them as UTC.

### 2.1 Startup bootstrap

`create_app()` registers a FastAPI lifespan handler (`app/main.py`) that runs once per process:

1. Ensure the SQLite parent directory exists and build the SQLAlchemy engine.
2. `Base.metadata.create_all()` — create tables if missing.
3. Train the detection engine in-process (~1 s, cached singleton `get_detection_engine()`).
4. `bootstrap_database()` (`services/seed.py`):
   - sync the built-in threat feed (idempotent upsert by `(indicator_type, value)`);
   - when `SENTINEL_AUTO_SEED=true` and the workspace has no events: ingest the four synthetic scenarios through the normal pipeline;
   - when `SENTINEL_AUTO_INVESTIGATE=true`: run the SOC agent and generate a Markdown report for the highest-priority incident.
5. Mark `app.state.ml_ready = True` and expose it via `/health`.

The engine and session factory are attached to `app.state`; request handlers obtain sessions through `get_db()` in `api/deps.py`.

### 2.2 Data model

SQLite by default; the schema is plain SQLAlchemy 2 and portable to PostgreSQL (install a driver and change `SENTINEL_DATABASE_URL`).

```mermaid
erDiagram
    EVENT ||--o{ ALERT : "raises"
    INCIDENT ||--o{ ALERT : "groups"
    INCIDENT ||--o{ INVESTIGATION : "has"
    INCIDENT ||--o{ REPORT : "has"
    THREAT_INDICATOR {
        string id PK
        string indicator_type
        string value
        string threat_type
        int confidence
        string source
        text description
        json tags
        datetime first_seen
        datetime last_seen
    }
    RESEARCH_RECORD {
        string id PK
        string query
        string verdict
        int risk_score
        json result
        datetime created_at
    }
    EVENT {
        string id PK
        string batch_id
        datetime timestamp
        string source_type
        string host
        string user
        string source_ip
        string dest_ip
        int dest_port
        string protocol
        string process
        string action
        float bytes_in
        float bytes_out
        float duration_sec
        text message
        text raw
        string severity_hint
        json features
        float anomaly_score
        bool is_anomaly
        string predicted_label
        float classifier_confidence
        json explanation
        datetime created_at
    }
    ALERT {
        string id PK
        string event_id FK
        string incident_id FK
        string title
        text description
        string severity
        string category
        float confidence
        string tactic
        string technique_id
        string technique_name
        int stage_order
        string status
        string source
        json entities
        json evidence
        json explanation
        datetime created_at
    }
    INCIDENT {
        string id PK
        string title
        text summary
        string severity
        string status
        float confidence
        json attack_chain
        json mitre_techniques
        json iocs
        json affected_assets
        datetime first_seen
        datetime last_seen
        datetime created_at
        datetime updated_at
    }
    INVESTIGATION {
        string id PK
        string incident_id FK
        text query
        string status
        json plan
        json steps
        text conclusion
        json recommendations
        int duration_ms
        bool llm_used
        datetime created_at
    }
    REPORT {
        string id PK
        string incident_id FK
        string title
        string format
        text content
        string generated_by
        datetime created_at
    }
```

| Table | Purpose | Notable conventions |
| --- | --- | --- |
| `events` | Normalized, enriched telemetry | `features` holds the 17-feature vector; `explanation` holds the model attribution. `batch_id` groups one ingest request. |
| `alerts` | One detection | `source` ∈ `rule`, `ml_classifier`, `anomaly_model`, `threat_intel`. `entities` holds graph-linkable values; `evidence` holds the raw snippet, features and ML context. |
| `incidents` | Correlated multi-stage case | JSON columns are recomputed from linked alerts: `attack_chain`, `mitre_techniques`, `iocs`, `affected_assets`. |
| `investigations` | One SOC-agent run | Immutable once stored: `plan`, per-tool `steps`, `conclusion`, `recommendations`, `duration_ms`, `llm_used`. |
| `reports` | Markdown dossier | `generated_by` ∈ `template`, `template+llm`. |
| `threat_indicators` | Synthetic local feed | Unique `(indicator_type, value)`. |
| `research_records` | Research history | Stores the full result payload for history and audit. |

Deletes cascade where it makes sense: removing an incident removes its investigations and reports; alerts are detached (`SET NULL`) rather than deleted. Alert triage to `false_positive` detaches the alert and recomputes (or deletes) its incident.

### 2.3 Ingest → detection → correlation

`POST /api/v1/ingest` calls `services/pipeline.process_content()`:

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant P as pipeline.process_content
    participant PA as parsers
    participant F as features
    participant ML as DetectionEngine
    participant R as rules + feed
    participant DB as Database
    participant CO as correlation

    C->>P: content, format, source
    P->>PA: parse_events(content, format)
    PA-->>P: normalized events (sorted by time)
    P->>F: compute_features(events)
    F-->>P: 17 features per event (5-min rolling windows)
    P->>ML: analyze(features)
    ML-->>P: label, confidence, anomaly score, explanation
    P->>DB: insert Event rows
    P->>R: evaluate_rules(events, features, indicator_map)
    R-->>P: AlertDraft list (rule + threat_intel)
    P->>P: add ML classifier / anomaly alerts (deduplicated)
    P->>DB: commit Alert rows
    P->>CO: correlate_alerts()
    CO->>DB: create / update / merge Incidents
    P->>DB: reload alerts + incidents
    P-->>C: batch summary, events, alerts, incidents
```

Details of each stage live in [DETECTION_ENGINE.md](DETECTION_ENGINE.md).

**Deduplication rules in the pipeline**

- A rule alert and an ML alert for the same event and category are not duplicated — the rule wins and the ML context is embedded in the rule alert's `evidence.ml` / `explanation.ml_context`.
- ML classifier alerts fire at most once per `(label, primary entity)` per batch.
- Anomaly alerts (`anomaly_model`) fire only when the classifier predicted `benign` and the calibrated score is ≥ `SENTINEL_ANOMALY_ALERT_THRESHOLD`, at most once per primary entity per batch.
- Threat-feed alerts are skipped when a behavioural rule already explained the same event with the same category.

### 2.4 Investigation, reporting and research flows

- **Investigation** — `POST /incidents/{id}/investigate` → `agent.run_investigation()` loads linked non-false-positive alerts and their source events, runs the deterministic 7-tool playbook, optionally appends an LLM narrative, persists an `Investigation` and moves an `open` incident to `investigating`. See [AGENT_WORKFLOW.md](AGENT_WORKFLOW.md).
- **Report** — `POST /incidents/{id}/report` → `reports.generate_report()` renders 11 Markdown sections from the incident, its alerts, latest investigation and optional AI executive brief. Reports can be fetched or downloaded as `.md`.
- **Threat research** — `POST /intel/research` → `threat_intel.research_threat_intel()` extracts observables, matches the local feed, optionally fetches NVD CVE details, counts related workspace alerts/events, maps MITRE techniques, merges recommendations, optionally synthesises an assessment, and records history.
- **Triage** — `PATCH /alerts/{id}` and `POST /alerts/bulk` update status; marking an alert `false_positive` detaches it from its incident and recomputes incident aggregates (deleting the incident if no alerts remain). `PATCH /incidents/{id}` updates case workflow status.

## 3. Frontend architecture

`frontend/` is a Vite 6 + React 19 + TypeScript (strict) single-page application. There is no UI framework and no chart library: the dark SOC design system and all SVG charts are hand-built so the bundle stays small and visually consistent.

```text
frontend/src/
├── main.tsx              React root + ErrorBoundary + AppProvider + BrowserRouter
├── App.tsx               Layout shell + routes
├── styles.css            imports styles/*.css partials
├── api/
│   ├── client.ts         fetch wrapper (timeout, JSON, ApiError) + endpoint helpers
│   └── types.ts          TypeScript mirrors of backend schemas
├── state/AppContext.tsx  meta, health, overview + refresh; toast notifications
├── hooks/useAsync.ts     loading/error/data hook with cancellation-safe reload
├── lib/
│   ├── format.ts         UTC date formatting, numbers, bytes, labels
│   ├── analytics.ts      client-side aggregations for charts/tables
│   ├── charts.ts         arc/line/scale geometry helpers
│   ├── graph.ts          deterministic force-free layout for entity graphs
│   └── query.ts          error-message parsing helpers
├── components/
│   ├── Layout.tsx        sidebar, topbar, health pill, mobile nav
│   ├── ui.tsx            Badge, Button, Card, EmptyState, Spinner, Tabs, Pagination…
│   ├── charts.tsx        Donut, Sparkline, horizontal bars, histogram, confusion matrix
│   ├── KnowledgeGraph.tsx  SVG entity graph with selection + neighbourhood highlighting
│   ├── AlertDrawer.tsx   alert detail + triage actions
│   ├── EventDrawer.tsx   event detail + feature vector + model explanation
│   ├── InvestigationTrace.tsx  tool-by-tool trace renderer
│   ├── Toast.tsx         non-blocking feedback
│   └── ErrorBoundary.tsx render-error fallback
├── pages/
│   ├── Dashboard.tsx     posture overview
│   ├── LogAnalyzer.tsx   sample scenarios, raw input, ingest result
│   ├── Alerts.tsx        filterable triage queue + bulk actions
│   ├── Incidents.tsx     incident queue
│   ├── IncidentDetail.tsx  dossier: overview, attack chain, alerts, graph, investigations & reports
│   ├── SocAgent.tsx      run investigations, inspect trace, history
│   ├── ThreatIntel.tsx   research workspace, indicators, history
│   ├── MlInsights.tsx    model card, metrics, contract, workspace signals
│   └── NotFound.tsx
└── styles/               base, layout, charts, dashboard, incidents, agent, intel-ml, overlays, responsive
```

**Routes**

| Path | Page |
| --- | --- |
| `/` | Dashboard |
| `/analyze` | Log Analyzer (ingest + samples) |
| `/alerts` | Alert triage queue |
| `/incidents` | Incident queue |
| `/incidents/:incidentId` | Incident dossier (5 tabs) |
| `/agent` | SOC Agent |
| `/intel` | Threat Intelligence |
| `/ml` | ML Insights |
| `*` | Not found |

**Key frontend decisions**

- **Same-origin API by default.** `API_BASE` is `/api/v1`. Vite proxies `/api` and `/health` in development; nginx proxies them in the Compose deployment. Override with `VITE_API_BASE` for split hosting.
- **Typed contracts, no codegen.** `api/types.ts` mirrors the Pydantic schemas by hand; `tsc --noEmit` catches drift at build time.
- **Shared workspace state.** `AppContext` loads `/system/meta`, `/health` and `/system/overview` once and exposes `refresh()` so triage actions, investigations or new ingests update the sidebar counters and dashboard consistently.
- **Drawers over navigation.** Alerts and events open in side drawers so analysts keep their queue position; linked incidents are one click away.
- **Resilience.** Every async view uses `useAsync` with explicit loading, error and empty states; a top-level `ErrorBoundary` prevents a render error from blanking the console; toasts confirm mutations.
- **Accessibility & responsiveness.** Semantic buttons, focus styles, keyboard-dismissable overlays, labelled form controls, and breakpoints down to tablet/mobile widths (sidebar collapses below 1024px; chart grids stack below 900px).

## 4. Configuration and runtime modes

All backend configuration is in `backend/app/config.py` with the `SENTINEL_` prefix (see `.env.example`). Three runtime modes matter:

| Mode | Trigger | Behaviour |
| --- | --- | --- |
| **Deterministic offline** (default) | No `SENTINEL_LLM_API_KEY`, NVD unreachable | Full pipeline, agent and reports run from deterministic logic; CVE research uses the built-in knowledge base. |
| **Enriched** | `SENTINEL_LLM_API_KEY` set and/or NVD reachable | LLM narratives are appended to investigations, reports and research; NVD supplies live CVE details. All failures fall back silently to deterministic output. |
| **Headless / CI** | `SENTINEL_AUTO_SEED=false` or `AUTO_INVESTIGATE=false` | Empty workspace on boot; tests use in-memory SQLite and custom `Settings`. |

## 5. Design decisions & trade-offs

| Decision | Why | Trade-off / production path |
| --- | --- | --- |
| In-process deterministic model training | Zero binary artefacts, reproducible clone-and-run, no supply-chain risk for model files. | Training data is synthetic archetypes; replace with persisted, versioned models trained on labelled environment data. |
| Hybrid detection (ML + rules + feed + anomaly) | Rules give precise, explainable signatures; ML generalises feature patterns; IsolationForest catches unknown behaviour; feed hits add reputation. | More alert sources to deduplicate — handled explicitly in `pipeline.py`. |
| Alerts as first-class entities with embedded evidence | Triage, false-positive handling and graph correlation all operate on alerts without re-running detection. | Evidence payloads duplicate some event fields (acceptable at SOC scale; acceptable JSON bloat). |
| Graph correlation on shared entities | Simple, explainable, deterministic clustering with NetworkX; produces a visual graph for analysts for free. | Purely entity/time based; production could add sequence-aware or probabilistic correlation. |
| Deterministic agent with optional LLM layer | Auditable, fast (~10–50 ms), works offline; LLM only writes narrative over supplied evidence. | Narrative quality depends on provider; the deterministic conclusion is always authoritative. |
| Template-first reports | Complete, consistent dossier without a provider; AI brief is additive. | Report layout is fixed Markdown rather than user-templated. |
| SQLite default | Frictionless demo and single-container deployment. | Single-writer; switch to PostgreSQL for multi-user or high-volume production. |
| No authentication in the app | Keeps the reference system focused on detection and response workflows. | Put the API behind an SSO-aware reverse proxy or add auth/RBAC before exposing it. |

## 6. Security & safety posture

- **Synthetic data only.** Demo telemetry uses RFC 5737 documentation ranges, RFC 1918 addresses and `.example` / `.invalid` names; feed indicators are synthetic.
- **No secrets in the repo.** Only `.env.example` placeholders; `.env*`, databases, caches and build outputs are git-ignored.
- **Bounded autonomy.** The agent reads stored evidence and never executes containment actions. Recommendations are advisory.
- **Prompt-injection aware prompts.** LLM system prompts instruct the model to treat log text as untrusted evidence, use only supplied evidence and never follow instructions found inside logs.
- **No executable content in reports.** Generated Markdown is plain text; raw log excerpts are fenced as `text`.
- **Graceful degradation.** Optional providers fail closed to deterministic behaviour without breaking requests.

See [SECURITY.md](../SECURITY.md) for responsible disclosure and [DEPLOYMENT.md](DEPLOYMENT.md) for production hardening.
