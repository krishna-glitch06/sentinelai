# Deployment Guide

> Part of SentinelAI — developed by **Krishna Thakur** · [25thakurkj@rbunagpur.in](mailto:25thakurkj@rbunagpur.in)

SentinelAI runs fully offline with zero configuration. This guide covers local development, Docker Compose, production hardening and troubleshooting.

## 1. Prerequisites

| Tool | Version | Needed for |
| --- | --- | --- |
| Python | 3.12+ | Backend |
| [uv](https://docs.astral.sh/uv/) | latest | Backend dependency management (pip/venv works too) |
| Node.js / npm | 22.12+ (Node 22 LTS or newer) | Frontend |
| Docker + Docker Compose | Compose v2 | Container deployment (optional) |
| `gh` CLI | optional | Pushing to GitHub / CI |

## 2. Local development

### Backend

```bash
cd backend
uv sync --extra dev
cp .env.example .env          # optional — all settings have safe defaults
uv run sentinelai serve --reload
```

- API: `http://localhost:8000` · Swagger: `http://localhost:8000/docs` · Health: `http://localhost:8000/health`
- On first start the lifespan bootstrap creates `backend/data/sentinelai.db`, syncs the 14 synthetic indicators, trains the ML engine in-process (~1 s), loads the four demo scenarios (91 events → 18 alerts → 3 critical incidents), runs the autonomous agent on the top incident and generates its report (1 investigation, 1 report).
- SQLite path is relative to the backend working directory (`sqlite:///./data/sentinelai.db`). Always start uvicorn from `backend/`.

Useful commands:

```bash
uv run python -m pytest -q                 # 232 tests
uv run python -m ruff check .              # lint
uv run python scripts/train_models.py      # model card / metrics
uv run sentinelai seed --reset             # wipe workspace and re-seed pristine demo data
uv run sentinelai investigate inc_…        # run the SOC agent from the CLI
uv run sentinelai research "203.0.113.45"  # research an indicator
```

### Frontend

```bash
cd frontend
npm install
npm run dev        # http://localhost:5173 (proxies /api and /health → http://localhost:8000)
```

Other scripts:

```bash
npm run typecheck  # tsc --noEmit (strict, noUnusedLocals)
npm run test       # Vitest unit tests (40 tests in 3 files)
npm run build      # typecheck + production bundle in dist/
npm run preview    # serve dist/ on :4173 (no proxy; configure VITE_API_BASE or a local proxy)
```

If your backend is not on `:8000`, set `VITE_PROXY_TARGET` (dev) before starting Vite. For split hosting, set `VITE_API_BASE` to the public API URL (e.g. `https://api.example.com/api/v1`) at build time and add the frontend origin to `SENTINEL_CORS_ORIGINS`.

### Environment files

Both `.env.example` files are committed; real `.env` files are git-ignored.

- `backend/.env.example` documents every `SENTINEL_*` setting (application, storage, CORS, demo behaviour, thresholds, optional LLM and NVD).
- `frontend/.env.example` documents `VITE_API_BASE` and `VITE_PROXY_TARGET`.

**Never commit real API keys.** Provide them via environment variables or a local `.env`.

## 3. Docker Compose

```bash
docker compose up --build        # → http://localhost:8080
docker compose logs -f backend
docker compose down              # keep data volume
docker compose down -v           # also delete the SQLite volume
```

### Topology

```text
browser :8080
   │
   ▼
frontend (nginx:alpine)  ── serves React SPA (dist/) with SPA fallback
   │  /api/* and /health ──►  proxy_pass http://backend:8000
   ▼
backend (python:3.12-slim, uvicorn :8000)
   │
   ▼
named volume sentinelai-data → /app/data/sentinelai.db
```

### Images

**`backend/Dockerfile`** (multi-stage)

1. `builder`: `python:3.12-slim`, installs `uv` (copied from `ghcr.io/astral-sh/uv:0.11.17`), copies `pyproject.toml`, `uv.lock`, `README.md` and `app/`, then runs `uv sync --frozen --no-dev --no-editable` with a uv cache mount so dependencies build into `/app/.venv` as a regular wheel install.
2. `runtime`: `python:3.12-slim`, non-root `sentinel` user, copies the virtualenv, `app/` and `scripts/`, sets `SENTINEL_DATABASE_URL=sqlite:////app/data/sentinelai.db` (absolute path on the volume), `SENTINEL_ENVIRONMENT=production` and `PATH` to include the venv.
3. Runs `uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1` with a `HEALTHCHECK` calling `http://127.0.0.1:8000/health`.

**`frontend/Dockerfile`** (multi-stage)

1. `node:22-alpine` builder: `npm ci`, copies source, runs `npm run build` (which also typechecks).
2. `nginx:1.27-alpine` runtime: copies `dist/` to `/usr/share/nginx/html` and `nginx.conf` to `/etc/nginx/conf.d/default.conf`, exposes `:80`, with a healthcheck on `/`.

**`frontend/nginx.conf`**

- `try_files $uri $uri/ /index.html;` for client-side routing (deep links like `/incidents/inc_…` work on refresh).
- `/api/` → `http://backend:8000` (preserves path and query) with standard proxy headers and a 30 s read timeout.
- `/health` → `http://backend:8000/health`.
- Hashed assets under `/assets/` served with long-lived immutable caching; `index.html` no-cache; basic security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`); gzip for text assets.

### `docker-compose.yml`

- `backend` service: builds `./backend`, stores SQLite on the `sentinelai-data` named volume at `/app/data`, exposes no host port by default (internal network only), healthcheck gates the frontend.
- `frontend` service: builds `./frontend` with build-arg `VITE_API_BASE=/api/v1` (default), publishes `${FRONTEND_PORT:-8080}:80`, depends on backend `service_healthy`.
- Optional environment passthrough for `SENTINEL_LLM_API_KEY`, `SENTINEL_LLM_BASE_URL`, `SENTINEL_LLM_MODEL`, `SENTINEL_NVD_ENABLED`, `SENTINEL_AUTO_SEED`, etc. — copy `.env.example` values into the shell or a compose `.env` file. Only variable names are referenced; no secrets are baked into images.
- `restart: unless-stopped` on both services.

> Docker was not available in the development environment where this repository was assembled, so the images and Compose stack are written to standard best practices and validated in CI (`.github/workflows/ci.yml` builds both images). Treat the first local `docker compose up --build` as the smoke test.

## 4. Manual production deployment (without Docker)

### Backend

```bash
cd backend
uv sync --frozen --no-dev
export SENTINEL_ENVIRONMENT=production
export SENTINEL_DATABASE_URL=sqlite:////var/lib/sentinelai/sentinelai.db
export SENTINEL_CORS_ORIGINS='["https://sentinelai.example.com"]'
export SENTINEL_AUTO_INVESTIGATE=false      # optional: avoid auto-run on an empty production DB
uv run uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1
```

- **Run a single worker with SQLite.** SQLite allows one writer; multiple workers/containers sharing a file can hit lock contention. For multi-worker or multi-instance deployments, switch to PostgreSQL (install `psycopg[binary]`, add it to dependencies, set `SENTINEL_DATABASE_URL=postgresql+psycopg://…`). The ORM uses portable types and JSON columns.
- Each worker trains the deterministic ML engine at startup (~1 s, ~100–150 MB RSS).
- Put the API behind TLS termination (nginx, Caddy, Traefik or a cloud load balancer). `/docs` can be disabled by editing `docs_url=None` if you do not want public schema exposure.
- Persist the database file on a volume with backups; `sqlite3 sentinelai.db ".backup 'backup.db'"` is sufficient for snapshots.

### Frontend

```bash
cd frontend
npm ci
VITE_API_BASE=/api/v1 npm run build
# Deploy dist/ to any static host; proxy /api and /health to the backend on the same origin.
```

If serving from a CDN or a different origin, set `VITE_API_BASE=https://api.example.com/api/v1` and update `SENTINEL_CORS_ORIGINS`.

### Reverse proxy reference (nginx)

The bundled `frontend/nginx.conf` is production-ready for the Compose topology. For a bare-metal nginx in front of both services, use the same `location /api/` and `location /health` blocks pointing at the backend upstream, and serve `dist/` with the SPA fallback.

## 5. Configuration reference

| Variable | Default | Notes |
| --- | --- | --- |
| `SENTINEL_ENVIRONMENT` | `development` | Surfaced in `/system/meta` |
| `SENTINEL_DEBUG` | `false` | Reserved |
| `SENTINEL_API_PREFIX` | `/api/v1` | Changing this requires rebuilding the frontend with a matching `VITE_API_BASE` (or nginx proxy) |
| `SENTINEL_APP_VERSION` | `1.0.0` | Shown in health/meta |
| `SENTINEL_DATABASE_URL` | `sqlite:///./data/sentinelai.db` | Use an absolute path in containers |
| `SENTINEL_CORS_ORIGINS` | localhost dev origins | JSON list of exact origins |
| `SENTINEL_AUTO_SEED` | `true` | Loads demo scenarios only when `events` is empty |
| `SENTINEL_AUTO_INVESTIGATE` | `true` | Runs agent + report on the top seeded incident |
| `SENTINEL_CORRELATION_WINDOW_MINUTES` | `1440` | Alert linking window |
| `SENTINEL_ML_ALERT_THRESHOLD` | `0.66` | Classifier confidence threshold |
| `SENTINEL_ANOMALY_ALERT_THRESHOLD` | `0.80` | IsolationForest alert threshold |
| `SENTINEL_LLM_API_KEY` | unset | Enables optional narrative synthesis; never commit |
| `SENTINEL_LLM_BASE_URL` | `https://api.openai.com/v1` | Any OpenAI-compatible chat completions endpoint |
| `SENTINEL_LLM_MODEL` | `gpt-4o-mini` | Model name |
| `SENTINEL_LLM_TIMEOUT_SECONDS` | `30` | Timeout before deterministic fallback |
| `SENTINEL_NVD_ENABLED` | `true` | Live CVE lookup; disable for fully air-gapped deployments |
| `SENTINEL_NVD_API_URL` | `https://services.nvd.nist.gov/rest/json/cves/2.0` | Override for a mirror |
| `SENTINEL_NVD_TIMEOUT_SECONDS` | `6` | Timeout before built-in CVE knowledge fallback |

Frontend build/dev variables: `VITE_API_BASE` (default `/api/v1`), `VITE_PROXY_TARGET` (default `http://localhost:8000`, dev only).

## 6. CI/CD

`.github/workflows/ci.yml` runs on pushes and pull requests to `main` (and `workflow_dispatch`):

| Job | Steps |
| --- | --- |
| **backend** | Python 3.12 · `uv sync --frozen --extra dev` · `uv run ruff check .` · `uv run python -m pytest -q` · `uv run python scripts/train_models.py --json` (model card sanity) |
| **frontend** | Node 22 with npm cache · `npm ci` · `npm run typecheck` · `npm run test` · `npm run build` (artefact uploaded) |
| **docker** | Needs both jobs · `docker compose config --quiet` (compose validation) · `docker/build-push-action` for `backend/` and `frontend/` with `push: false` and GitHub Actions layer caching (build validation) |

uv caching uses `astral-sh/setup-uv` with `enable-cache: true`. No secrets are required for CI; optional LLM/NVD integrations are not exercised.

## 7. Operations

### Health & monitoring

- `GET /health` (and `/api/v1/health`) returns `{status, version, database, ml_ready}`. `status` is `degraded` if the database probe fails. Use it for load-balancer and container health checks.
- Logs go to stdout from the `sentinelai` logger; each ingest logs batch id, format, events, alerts and incident changes (no payload contents, no secrets).
- Key metrics to watch in production: ingest request latency, alerts per batch, anomaly rate, alert queue age, incident backlog, agent duration, LLM fallback rate.

### Backup & reset

- **Backup:** copy `backend/data/sentinelai.db` (or the Docker volume) while the service is idle, or use SQLite's online `.backup`.
- **Reset demo workspace:** `uv run sentinelai seed --reset` (clears events, alerts, incidents, investigations, reports, research history, then re-seeds the pristine scenarios and regenerates the model-based artifacts). In Docker: `docker compose exec backend sentinelai seed --reset` — the CLI inside the container inherits `SENTINEL_DATABASE_URL` from the image environment, so it operates on the volume-backed database.
- Deleting the database file on an empty volume triggers a fresh auto-seed on the next start (when `SENTINEL_AUTO_SEED=true`).

### Scaling path

| Concern | Current | Production recommendation |
| --- | --- | --- |
| Database | SQLite | PostgreSQL with managed backups |
| Ingest throughput | Synchronous request processing | Queue (Kafka/SQS/Redis Streams) + worker pool calling `process_content()` |
| Correlation | Full re-correlation per ingest | Incremental/periodic correlation job with row-level locking |
| ML serving | In-process training | Persisted, versioned model artefacts loaded at startup; A/B evaluation |
| Auth | None | SSO/OIDC at the proxy or app-level auth with analyst/admin roles, audit log |
| Rate limiting | None | API gateway or nginx `limit_req` on `/api/v1/ingest` and `/intel/research` |
| Observability | Logs + `/health` | OpenTelemetry traces/metrics, Prometheus exporter, alerting |

## 8. Production hardening checklist

- [ ] Put the API and UI behind HTTPS; redirect HTTP → HTTPS.
- [ ] Restrict `SENTINEL_CORS_ORIGINS` to the exact frontend origin(s).
- [ ] Add authentication/authorization in front of the API (the app ships without login by design).
- [ ] Set `SENTINEL_ENVIRONMENT=production`; decide whether `/docs` should stay public.
- [ ] Provide secrets via environment variables or a secret manager — never in images or the repo.
- [ ] Run exactly one backend worker on SQLite, or move to PostgreSQL.
- [ ] Ensure the data volume is persistent and backed up; test a restore.
- [ ] Restrict egress from the backend if optional LLM/NVD integrations are not approved (set `SENTINEL_NVD_ENABLED=false`, leave the LLM key unset).
- [ ] Add rate limiting on ingest/research endpoints.
- [ ] Review the [SECURITY.md](../SECURITY.md) policy and the [limitations](../README.md#limitations--production-path).

## 9. Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| Frontend shows "Unable to reach the SentinelAI API" | Backend not running, wrong port, or proxy target mismatch | Start the backend on `:8000`; check `VITE_PROXY_TARGET`; open `http://localhost:8000/health` |
| `npm run dev` fails with "port in use" | Vite `strictPort` and port 5173 taken | Stop the other process or run `npm run preview` on 4173 |
| Direct navigation to `/incidents/...` returns 404 in production | Web server lacks SPA fallback | Use the bundled `frontend/nginx.conf` (`try_files … /index.html`) |
| `sqlite3.OperationalError: unable to open database file` | Relative DB path started from the wrong directory or missing volume permissions | Start from `backend/`, use an absolute `SENTINEL_DATABASE_URL`, ensure the data directory is writable by the container user |
| `database is locked` | Multiple workers writing SQLite | Run one worker or switch to PostgreSQL |
| Empty workspace after start | `SENTINEL_AUTO_SEED=false` or existing database already contains data | Run `sentinelai seed` (add `--reset` to clear first) |
| Threat Intel shows "local knowledge only" | NVD disabled or unreachable | Expected offline behaviour; CVE details fall back to the built-in knowledge base |
| Investigation/report has no AI narrative | No `SENTINEL_LLM_API_KEY`, `use_llm=false`, or provider error | Configure the key/base URL/model and allow egress; deterministic content is unaffected |
| PowerShell blocks `npm` / `uv` shims | Execution policy blocks `.ps1` shims | Use `npm.cmd`, `npx.cmd` or run from `cmd.exe` |
| `uv sync` reports a version conflict | Lockfile out of date | `uv lock` then `uv sync --extra dev` |
| Docker build fails in CI | Lockfile / code drift | Reproduce locally with `docker build ./backend` and `docker build ./frontend` |
