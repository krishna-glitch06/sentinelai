# Contributing to SentinelAI

Thanks for your interest in improving SentinelAI. This guide covers the local
workflow, coding standards and test expectations.

## Development setup

1. Fork and clone the repository.
2. Backend (Python 3.12+):
   ```bash
   cd backend
   uv sync --extra dev  # or: python -m venv .venv && pip install -e ".[dev]"
   ```
3. Frontend (Node 22.12+):
   ```bash
   cd frontend
   npm install
   ```
4. Create a branch:
   ```bash
   git checkout -b feat/short-description
   ```

## Running checks before opening a PR

```bash
# Backend
cd backend
uv run ruff check .
uv run pytest -q

# Frontend
cd frontend
npm run typecheck
npm run test
npm run build
```

CI runs the same checks on every pull request.

## Project conventions

- **Backend**: FastAPI routers live in `app/api/`, business logic in
  `app/services/`. Keep route handlers thin and test services directly.
- **Detection changes**: any change to features, synthetic training data or
  scoring thresholds must keep the ML tests green and include a short rationale
  in the PR. The feature vector order in `app/core/constants.py` is part of the
  model contract — do not reorder it without retraining.
- **Frontend**: React + TypeScript strict mode. Reusable UI lives in
  `src/components/`, route-level views in `src/pages/`. API access goes through
  `src/api/client.ts`.
- **Synthetic data policy**: demo scenarios and built-in threat intelligence are
  synthetic. Use reserved documentation IP ranges (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`) and clearly fictitious domains. Never
  commit real customer logs, credentials or live malware indicators.
- **Commits**: use imperative, scoped messages (e.g. `feat(backend): add ...`).

## Reporting bugs / requesting features

Open an issue with reproduction steps, expected vs. actual behaviour, and your
environment details. For security issues, follow [SECURITY.md](SECURITY.md).
You can also contact the maintainer, Krishna Thakur, at
[25thakurkj@rbunagpur.in](mailto:25thakurkj@rbunagpur.in).
