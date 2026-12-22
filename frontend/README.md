# SentinelAI Frontend

React 19 + TypeScript (strict) + Vite console for **SentinelAI — Autonomous
Cybersecurity Intelligence System**. It provides an analyst-grade dark SOC
interface for the FastAPI backend: dashboard, log analyzer, alert triage,
incident dossiers, autonomous SOC agent, threat-intelligence research and ML
insights.

Developed by [Krishna Thakur](mailto:25thakurkj@rbunagpur.in).

See the [root README](../README.md) for the project overview and backend setup.

## Quick start

Requires Node.js 22.12+ (Node 22 LTS or newer).

```bash
npm install
npm run dev        # http://localhost:5173
```

The Vite dev server proxies `/api` and `/health` to `http://localhost:8000`.
Start the backend first (see [`backend/README.md`](../backend/README.md)).

## Scripts

| Command | Purpose |
| --- | --- |
| `npm run dev` | Start the Vite dev server with API proxy on port 5173 |
| `npm run build` | Typecheck (`tsc --noEmit`) and build the production bundle to `dist/` |
| `npm run preview` | Preview the production build on port 4173 |
| `npm run typecheck` | Strict TypeScript check |
| `npm run test` | Run the Vitest unit tests (40 tests in 3 files) |
| `npm run test:watch` | Run Vitest in watch mode |

> On Windows PowerShell, use `npm.cmd` if execution policy blocks the `npm` shim.

## Configuration

Copy `.env.example` to `.env` only if you need to override defaults:

| Variable | Default | Purpose |
| --- | --- | --- |
| `VITE_API_BASE` | `/api/v1` | Browser-facing API base URL (baked in at build time) |
| `VITE_PROXY_TARGET` | `http://localhost:8000` | Dev-server proxy target for `/api` and `/health` |

For a split deployment, set `VITE_API_BASE=https://api.example.com/api/v1` at
build time and add the frontend origin to the backend's
`SENTINEL_CORS_ORIGINS`.

## Structure

```text
src/
├── api/          # typed fetch client and API contracts
├── components/   # Layout, drawers, charts, knowledge graph, trace renderer, UI primitives
├── hooks/        # useAsync data-loading helper
├── lib/          # formatting, analytics, graph layout, chart geometry + unit tests
├── pages/        # Dashboard, LogAnalyzer, Alerts, Incidents, IncidentDetail, SocAgent, ThreatIntel, MlInsights, NotFound
├── state/        # AppContext (meta, health, overview)
├── styles/       # design tokens and responsive CSS by concern
├── App.tsx       # routes and providers
└── main.tsx      # entry point
```

- **Design system:** custom CSS variables and components in `src/styles/`
  (no UI framework).
- **Charts:** hand-built responsive SVG components in `components/charts.tsx`
  and `lib/charts.ts` (no chart library).
- **Routing:** `react-router-dom` with deep links; nginx uses SPA fallback in
  production (`nginx.conf`).
- **Container:** multi-stage `Dockerfile` builds the SPA with Node 22 and serves
  it from nginx with `/api` proxied to the `backend` service.

## Testing

```bash
npm run typecheck
npm run test
npm run build
```

## Author

**Krishna Thakur** · [25thakurkj@rbunagpur.in](mailto:25thakurkj@rbunagpur.in) ·
[@krishna-glitch06](https://github.com/krishna-glitch06)
