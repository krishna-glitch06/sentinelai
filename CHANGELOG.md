# Changelog

All notable changes to SentinelAI are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

_Nothing yet._

## [1.0.0] - 2026-12-22

Initial public release of **SentinelAI — Autonomous Cybersecurity Intelligence System**,
developed by [Krishna Thakur](https://github.com/krishna-glitch06).

### Added

- **Ingestion** — parsers for syslog, JSON Lines, CSV network flows and Zeek
  `conn.log`; batch ingestion API, sample scenario library, event explorer and
  detection analytics.
- **Feature engineering** — stable 17-feature contract with 5-minute rolling
  windows per source IP.
- **Machine learning** — `RandomForestClassifier` attack classifier (8 classes)
  and benign-trained `IsolationForest` anomaly detector, with per-event
  explanations (occlusion-delta contributions, anomaly z-scores, class
  probabilities) and a reproducible model card (`scripts/train_models.py`).
- **Detection rules & threat feed** — deterministic rules for brute force,
  credential compromise, port scanning, web exploitation, privilege escalation,
  lateral movement, data exfiltration and threat-feed matches; built-in
  synthetic 14-indicator feed with IOC matching.
- **Alert triage** — unified alert queue with filters, search, CSV export, single
  and bulk status workflows, false-positive handling and automatic incident
  re-correlation.
- **Correlation engine** — NetworkX entity graph clustering alerts into
  multi-stage incidents with ordered attack chains, affected assets, IOCs,
  MITRE ATT&CK techniques and confidence scoring.
- **Threat intelligence** — research workspace for IPs, domains, URLs, hashes,
  CVEs and free-text questions; workspace correlation; optional live NVD CVE
  lookup with offline fallback; research history.
- **Autonomous SOC agent** — 7-step deterministic investigation playbook
  (`collect_evidence`, `threat_enrichment`, `graph_analysis`, `mitre_mapping`,
  `threat_research`, `hypothesis`, `recommendations`) with a full execution
  trace, prioritised defensive recommendations and optional LLM narrative
  synthesis with prompt-injection guardrails.
- **Incident reporting** — 11-section Markdown incident dossier with timeline,
  attack chain, MITRE mapping, IOCs, raw evidence, explainability detail,
  investigation conclusion and recommendations; downloadable `.md`.
- **Web console** — React 19 + TypeScript (strict) + Vite SPA with Dashboard,
  Log Analyzer, Alerts, Incidents (five-tab dossier, entity graph), SOC Agent,
  Threat Intelligence and ML Insights; custom dark SOC design system and SVG
  charts; responsive layout.
- **CLI** — `sentinelai serve | seed | investigate | report | research | model-info`.
- **Demo workspace** — four synthetic, safe scenarios (web-to-exfil CSV/JSONL,
  recon-to-lateral syslog, beacon-to-exfil CSV, benign baseline) with automatic
  seeding, top-incident investigation and report generation on first start.
- **Engineering** — 232 backend pytest tests, 40 frontend Vitest tests, Ruff,
  strict TypeScript, multi-stage Dockerfiles, Docker Compose, nginx SPA + API
  reverse proxy, health checks and GitHub Actions CI.
- **Documentation** — README, architecture, API reference, detection engine,
  agent workflow, deployment guide and live UI screenshots.

### Fixed

- Anchored the backend runtime ignore rule (`/data/`) so
  `backend/app/data/threat_feed.json` is committed and shipped in clean
  checkouts, Docker images and CI.
- Corrected contributing instructions to use `uv sync --extra dev` and the
  actual frontend npm scripts.
- Updated frontend tooling to Vitest 5 (Node 22.12+) and GitHub Actions to
  Node 24 runtimes; `npm audit` now reports zero vulnerabilities.

[Unreleased]: https://github.com/krishna-glitch06/sentinelai/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/krishna-glitch06/sentinelai/releases/tag/v1.0.0
