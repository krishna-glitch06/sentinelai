# API Reference

> Part of SentinelAI — developed by **Krishna Thakur** · [25thakurkj@rbunagpur.in](mailto:25thakurkj@rbunagpur.in)

Base URL (default): `http://localhost:8000/api/v1`

Interactive, always-current documentation is generated from the FastAPI schemas:

- Swagger UI — `http://localhost:8000/docs`
- ReDoc — `http://localhost:8000/redoc`
- OpenAPI JSON — `http://localhost:8000/openapi.json`

Outside the prefix, the backend also exposes `GET /` (service banner) and `GET /health` (alias of `/api/v1/health`) for container health checks.

## Conventions

- **Content type:** JSON (`application/json`) except `GET /reports/{report_id}/download`, which returns `text/markdown`.
- **Timestamps:** ISO-8601 UTC. Requests are not accepted with timestamps; event timestamps come from the ingested content. Responses are naive-UTC datetimes serialized by Pydantic (e.g. `2026-12-22T13:12:28`); the frontend treats and formats them as UTC.
- **IDs:** prefixed random hex strings — `evt_…` events, `alt_…` alerts, `inc_…` incidents, `inv_…` investigations, `rep_…` reports, `ioc_…` indicators, `res_…` research records, `bat_…` ingest batches.
- **Pagination:** `limit` / `offset` query parameters. List envelopes are `{items, total, limit, offset}` for events and alerts, and `{items, total}` for incidents and indicators.
- **Errors:** standard FastAPI shape:

  ```json
  { "detail": "Incident not found" }
  ```

  | Status | When |
  | --- | --- |
  | `404` | Unknown ID (alert, event, incident, report) or bulk update references missing alerts |
  | `409` | Investigation requested for an incident with no linked alerts |
  | `422` | Request validation failure, or ingest content that yields no parsable events |
  | `500` | Unexpected server error |

### Enumerations

| Enum | Values |
| --- | --- |
| `severity` | `low`, `medium`, `high`, `critical` |
| `AlertStatus` | `open`, `acknowledged`, `resolved`, `false_positive` |
| `IncidentStatus` | `open`, `investigating`, `contained`, `resolved` |
| `IngestFormat` | `auto`, `syslog`, `json`, `csv`, `zeek` |
| Alert `source` | `rule`, `ml_classifier`, `anomaly_model`, `threat_intel` |
| Alert `category` | `port_scan`, `web_attack`, `brute_force`, `privilege_escalation`, `lateral_movement`, `malware_beacon`, `data_exfiltration`, `phishing`, `malware`, `anomalous_activity` (feed-only categories: `phishing`, `malware`; anomaly-only: `anomalous_activity`) |
| Classifier labels | `benign`, `brute_force`, `data_exfiltration`, `lateral_movement`, `malware_beacon`, `port_scan`, `privilege_escalation`, `web_attack` |
| Investigation `status` | `completed` |
| Research `verdict` | `malicious`, `suspicious`, `informational`, `unknown` |
| Indicator `indicator_type` | `ip`, `domain`, `url`, `sha256`, `sha1`, `md5` |

---

## System

### `GET /health`

Liveness and readiness probe. Also available at `GET /health` (outside the prefix).

```json
{ "status": "ok", "version": "1.0.0", "database": "ok", "ml_ready": true }
```

`status` becomes `"degraded"` if the database probe fails.

### `GET /system/meta`

Runtime capabilities and feature switches used by the UI.

```json
{
  "name": "SentinelAI",
  "version": "1.0.0",
  "environment": "development",
  "llm_enabled": false,
  "nvd_enabled": true,
  "auto_seed": true,
  "demo_seeded": true,
  "alert_thresholds": { "ml_classifier": 0.66, "anomaly": 0.80 },
  "capabilities": ["Log & flow ingestion (syslog, JSON Lines, CSV, Zeek conn.log)", "..."]
}
```

### `GET /system/overview`

Aggregated workspace counts and recent items that power the dashboard.

```json
{
  "events": { "total": 91, "anomalies": 33, "anomaly_rate": 0.3626, "mean_anomaly_score": 0.55 },
  "alerts": {
    "total": 18, "open": 18,
    "by_severity": { "critical": 7, "high": 9, "medium": 2 },
    "by_status": { "open": 18 },
    "by_severity_ordered": [ { "key": "low", "count": 0 }, "…" ],
    "by_category": [ { "key": "brute_force", "label": "Credential Attack", "count": 5 }, "…" ],
    "by_source": [ { "key": "rule", "count": 11 }, { "key": "ml_classifier", "count": 5 }, { "key": "threat_intel", "count": 2 } ]
  },
  "incidents": {
    "total": 3, "active": 3,
    "by_severity": { "critical": 3 }, "by_status": { "open": 2, "investigating": 1 },
    "recent": [ "IncidentSummary" ]
  },
  "artifacts": { "reports": 1, "investigations": 1, "threat_indicators": 14 },
  "recent_alerts": [ "AlertOut" ]
}
```

`incidents.recent` contains up to 5 incidents ordered by severity, confidence, then recency. `recent_alerts` contains the 6 newest alerts.

---

## Ingest & events

### `POST /ingest`

Parse, enrich, detect and correlate raw logs or network flows. Runs the full pipeline synchronously and returns everything the batch produced.

**Request body**

| Field | Type | Required | Constraints / default |
| --- | --- | --- | --- |
| `content` | string | yes | 1 – 2,000,000 characters |
| `source` | string | no | ≤ 80 chars, default `"manual-upload"` |
| `format` | string | no | `auto` (default) · `syslog` · `json` · `csv` · `zeek` |

```bash
curl -X POST http://localhost:8000/api/v1/ingest \
  -H "Content-Type: application/json" \
  -d '{
    "source": "edge-collector",
    "format": "json",
    "content": "{\"timestamp\":\"2026-01-01T03:10:00Z\",\"source_type\":\"auth\",\"host\":\"vpn-01\",\"user\":\"jdoe\",\"source_ip\":\"203.0.113.45\",\"action\":\"failed_login\",\"message\":\"Failed password for jdoe\"}"
  }'
```

**Response `IngestResponse`**

```json
{
  "batch_id": "bat_…",
  "format": "json",
  "source": "edge-collector",
  "message": "Parsed 1 event(s) from json content; raised 1 alert(s) and touched 0 incident(s).",
  "stats": {
    "lines_received": 1, "events_parsed": 1, "lines_skipped": 0,
    "alerts_created": 1, "incidents_created": 0, "incidents_updated": 0,
    "anomalies_detected": 0,
    "by_category": { "brute_force": 1 },
    "by_predicted_label": { "benign": 1 }
  },
  "events": [ "EventOut" ],
  "alerts": [ "AlertOut" ],
  "incident_ids": [],
  "incidents": [ "IncidentSummaryOut" ]
}
```

- `alerts_created` counts alerts whose underlying event belongs to this batch (after correlation).
- `incident_ids` lists every incident touched by the batch's alerts; `incidents` contains their fresh summaries.
- Returns `422` with `{"detail": "No parsable events were found…"}` when no events can be extracted.

### `GET /ingest/samples`

Returns the four bundled synthetic scenarios. No parameters.

`SampleListOut` → `items: SampleScenario[]`

| Field | Description |
| --- | --- |
| `id` | `web-to-exfil`, `recon-to-lateral`, `beacon-to-exfil`, `benign-baseline` |
| `title`, `subtitle`, `description` | Display copy |
| `format` | Suggested ingest format (`json`, `syslog`, `csv`) |
| `source` | Suggested source label |
| `event_count_hint` | Human-readable hint (e.g. "13 events · 7 alerts") |
| `highlights` | List of notable behaviours in the scenario |
| `content` | Ready-to-ingest raw content (timestamps relative to request time) |

### `GET /ingest/batches`

Summarise ingested batches, newest first.

| Query | Default | Constraints |
| --- | --- | --- |
| `limit` | `30` | 1 – 100 |

```json
{
  "items": [
    {
      "batch_id": "bat_…", "event_count": 31,
      "first_seen": "2026-12-22T13:12:28Z", "last_seen": "2026-12-22T15:47:28Z",
      "anomalies": 0, "alerts": 0, "incident_ids": []
    }
  ],
  "total": 4
}
```

### `GET /ingest/events`

Paginated event explorer, newest event timestamp first.

| Query | Type | Default | Notes |
| --- | --- | --- | --- |
| `batch_id` | string | — | Exact match |
| `source_type` | string | — | Exact match |
| `predicted_label` | string | — | Exact match |
| `is_anomaly` | bool | — | `true` / `false` |
| `q` | string | — | Case-insensitive substring over message, raw, host, user, source_ip, dest_ip, process (≤ 200 chars) |
| `limit` | int | `50` | 1 – 250 |
| `offset` | int | `0` | ≥ 0 |

Response `EventListOut` → `{ items: EventOut[], total, limit, offset }`.

**`EventOut`**

| Field | Type | Notes |
| --- | --- | --- |
| `id`, `batch_id` | string | |
| `timestamp` | datetime | Event time (UTC) |
| `source_type` | string | e.g. `auth`, `web`, `system`, `network`, `generic` |
| `host`, `user`, `source_ip`, `dest_ip`, `protocol`, `process`, `action`, `severity_hint` | string \| null | Normalized fields |
| `dest_port` | int \| null | |
| `bytes_in`, `bytes_out`, `duration_sec` | number | Bytes / seconds |
| `message`, `raw` | string | Normalized message and original line |
| `features` | object | 17-feature vector |
| `anomaly_score` | number | 0 – 1 calibrated IsolationForest score |
| `is_anomaly` | bool | IsolationForest decision |
| `predicted_label` | string | Classifier label |
| `classifier_confidence` | number | 0 – 1 |
| `explanation` | object | `method`, `impact_kind`, `baseline`, `top_features[]`, `summary`, `predicted_label`, `confidence`, `anomaly_score` |

### `GET /ingest/events/{event_id}`

Returns one `EventOut`, or `404`.

---

## Alerts

### `GET /alerts`

Paginated alert queue, newest `created_at` first.

| Query | Type | Default | Notes |
| --- | --- | --- | --- |
| `severity` | string | — | `low` · `medium` · `high` · `critical` |
| `status` | string | — | `open` · `acknowledged` · `resolved` · `false_positive` |
| `category` | string | — | Taxonomy key |
| `source` | string | — | `rule` · `ml_classifier` · `anomaly_model` · `threat_intel` |
| `incident_id` | string | — | Exact match |
| `q` | string | — | Substring over title, description and serialized evidence (≤ 200 chars) |
| `limit` | int | `50` | 1 – 250 |
| `offset` | int | `0` | ≥ 0 |

Response `AlertListOut` → `{ items: AlertOut[], total, limit, offset }`.

**`AlertOut`**

| Field | Type | Notes |
| --- | --- | --- |
| `id`, `event_id`, `incident_id` | string \| null | `incident_id` is null for standalone alerts |
| `title`, `description` | string | |
| `severity`, `category`, `status`, `source` | string | Enums above |
| `confidence` | number | 0 – 1 |
| `tactic`, `technique_id`, `technique_name` | string \| null | MITRE ATT&CK mapping |
| `stage_order` | int | Attack-chain ordering hint (1–7, 0 = none) |
| `entities` | object | Graph-linkable entities: `source_ips`, `internal_ips`, `external_ips`, `hosts`, `users`, `domains`, `hashes` |
| `evidence` | object | `message`, `raw`, `host`, `user`, `source_ip`, `dest_ip`, `dest_port`, `action`, `process`, `timestamp`, `features`, `ml` (`predicted_label`, `classifier_confidence`, `anomaly_score`, `is_anomaly`, `summary`), `reason` |
| `explanation` | object | Rule explanation (`reason`, `rule: true`, `ml_context`) or model explanation (`method`, `top_features`) or `matched_indicator` for feed hits |
| `created_at` | datetime | Ingestion time |

### `GET /alerts/{alert_id}`

Returns one `AlertOut`, or `404`.

### `PATCH /alerts/{alert_id}`

Update triage status.

```json
{ "status": "acknowledged" }
```

- `false_positive` detaches the alert from its incident and recomputes the incident's aggregates (deleting the incident if no alerts remain).
- Moving an alert **out of** `false_positive` (e.g. back to `open`) re-runs correlation so the alert can join an incident again.

Returns the updated `AlertOut`.

### `POST /alerts/bulk`

Apply the same status to up to 200 alerts.

```json
{ "ids": ["alt_…", "alt_…"], "status": "resolved" }
```

- `ids`: 1 – 200 unique or duplicate IDs (duplicates are processed once). If any ID is missing → `404` with the first five missing IDs and **no** changes applied.
- Returns:

```json
{ "updated": 2, "items": [ "AlertOut" ] }
```

`updated` counts the alerts included in the request (`items` in request order, de-duplicated).

---

## Incidents

### `GET /incidents`

Incident queue, ordered by severity (critical → low), then `last_seen` descending.

| Query | Type | Default | Notes |
| --- | --- | --- | --- |
| `severity` | string | — | Exact match |
| `status` | string | — | `open` · `investigating` · `contained` · `resolved` |
| `q` | string | — | Substring over title and summary (≤ 200 chars) |
| `limit` | int | `50` | 1 – 200 |
| `offset` | int | `0` | ≥ 0 |

Response `IncidentListOut` → `{ items: IncidentSummaryOut[], total }`.

**`IncidentSummaryOut`**

| Field | Type | Notes |
| --- | --- | --- |
| `id`, `title`, `summary` | string | Derived from ordered attack stages |
| `severity`, `status` | string | |
| `confidence` | number | Blend of strongest and average alert confidence |
| `categories` | string[] | Distinct categories in attack-chain order |
| `alert_count` | int | Linked alerts (excluding detached false positives) |
| `mitre_techniques` | object[] | `technique_id`, `technique_name`, `tactic` |
| `iocs` | object[] | `type`, `value`, `malicious`, `threat_type`, `confidence`, `source` |
| `affected_assets` | object | `hosts[]`, `users[]`, `internal_ips[]` |
| `first_seen`, `last_seen` | datetime | From alert event times |
| `created_at`, `updated_at` | datetime | |

### `GET /incidents/{incident_id}`

Full dossier. Response `IncidentDetailOut` extends the summary with:

| Field | Type | Notes |
| --- | --- | --- |
| `attack_chain` | object[] | Ordered stages: `order`, `category`, `label`, `tactic`, `technique_id`, `technique_name`, `alert_count`, `severity`, `first_seen`, `last_seen` |
| `alerts` | `AlertOut[]` | Linked alerts ordered by event time |
| `graph` | object | `{ nodes: [...], edges: [...], stats: {...} }` — nodes have `id`, `type`, `label`, `degree`, `meta`; edges have `source`, `target`, `relation` |
| `reports` | object[] | `ReportSummaryOut[]` (newest first, no content) |
| `investigations` | object[] | `InvestigationSummaryOut[]` (newest first, no steps) |

### `PATCH /incidents/{incident_id}`

Update case workflow status.

```json
{ "status": "contained" }
```

Returns `IncidentSummaryOut`.

### `POST /incidents/{incident_id}/investigate`

Run the autonomous SOC analyst playbook on the incident. The body is optional.

```json
{ "query": "Focus on how the attacker moved from web-01 to db-01", "use_llm": true }
```

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `query` | string \| null | `null` | Analyst focus, ≤ 1000 chars. Echoed in the investigation and report. |
| `use_llm` | bool | `true` | Only takes effect when an LLM key is configured. |

Returns `InvestigationOut`:

| Field | Notes |
| --- | --- |
| `id`, `incident_id`, `query`, `status` (`completed`), `created_at`, `duration_ms`, `llm_used` | Metadata |
| `conclusion` | Markdown: **Verdict**, assessment bullets, narrative, gaps/uncertainty, optional AI Analyst Narrative |
| `plan` | Ordered tool plan: `order`, `tool`, `title`, `objective` |
| `steps` | Per-tool results: `order`, `tool`, `title`, `status`, `duration_ms`, `summary`, `findings[]`, `input`, `data` |
| `recommendations` | `{ priority: "Immediate" \| "Short-term" \| "Long-term", action, rationale, source }[]` |

Side effects: persists the investigation; if the incident is `open` it becomes `investigating`. Returns `409` if the incident has no linked alerts.

### `GET /incidents/{incident_id}/investigations`

Returns `InvestigationOut[]` (newest first, includes steps and recommendations). `404` if the incident does not exist.

### `POST /incidents/{incident_id}/report`

Generate a Markdown dossier from the incident, its alerts and latest investigation. Optional body:

```json
{ "use_llm": true }
```

Returns `ReportOut`:

| Field | Notes |
| --- | --- |
| `id`, `incident_id`, `title`, `format` (`markdown`), `generated_by` (`template` \| `template+llm`), `created_at` | Metadata |
| `content` | Full Markdown report (11 sections — see [AGENT_WORKFLOW.md](AGENT_WORKFLOW.md#6-incident-reports)) |

### `GET /incidents/{incident_id}/reports`

Returns `ReportSummaryOut[]` (newest first, without content).

---

## Reports

### `GET /reports/{report_id}`

Returns `ReportOut` (with `content`), or `404`.

### `GET /reports/{report_id}/download`

Returns the report as a downloadable Markdown file.

- `Content-Type: text/markdown; charset=utf-8`
- `Content-Disposition: attachment; filename="sentinelai-{incident_id}-{report_id}.md"`

```bash
curl -OJ http://localhost:8000/api/v1/reports/rep_…/download
```

---

## Threat intelligence

### `GET /intel/indicators`

List feed indicators ordered by confidence descending, then value.

| Query | Type | Default | Notes |
| --- | --- | --- | --- |
| `indicator_type` | string | — | Case-insensitive: `ip`, `domain`, `url`, `sha256`, `sha1`, `md5` |
| `q` | string | — | Substring over value, description, threat_type, source (≤ 200 chars) |
| `limit` | int | `100` | 1 – 250 |
| `offset` | int | `0` | ≥ 0 |

Response `IndicatorListOut` → `{ items: IndicatorOut[], total }`.

**`IndicatorOut`:** `id`, `indicator_type`, `value`, `threat_type`, `confidence` (0–100), `source`, `description`, `tags[]`, `first_seen`, `last_seen`.

### `POST /intel/indicators/sync`

No request body. Upserts the bundled feed file and returns:

```json
{ "added": 0, "updated": 14, "total": 14 }
```

### `POST /intel/research`

Research an IP, domain, URL, hash, CVE ID or free-text question.

```json
{ "query": "Is 203.0.113.45 involved in our alerts?", "use_llm": true }
```

| Field | Type | Constraints / default |
| --- | --- | --- |
| `query` | string | 2 – 1000 chars, required |
| `use_llm` | bool | default `true` (effective only with an LLM key) |

**Response `IntelResearchResponse`**

| Field | Type | Notes |
| --- | --- | --- |
| `query` | string | Echo |
| `verdict` | string | `malicious` · `suspicious` · `informational` · `unknown` |
| `risk_score` | int | 0 – 100 |
| `summary` | string | Markdown deterministic assessment (+ optional `### AI Analyst Assessment`) |
| `observables` | object | Extracted values grouped by type (`ip`, `domain`, `url`, `sha256`, `sha1`, `md5`, `cve`) |
| `local_matches` | `IndicatorOut[]` | Feed hits |
| `cve_details` | object[] | For each CVE: `cve_id`, `description`, `cvss_score`, `severity`, `published`, `references[]`, `source` |
| `mitre_techniques` | object[] | `technique_id`, `technique_name`, `tactic` |
| `recommendations` | object[] | `priority`, `action`, `rationale`, `source` |
| `related_alerts`, `related_events` | int | Workspace activity referencing the observables |
| `sources` | string[] | e.g. `SentinelAI Built-in Threat Feed (synthetic)`, `NVD API 2.0 (NIST)`, `MITRE ATT&CK knowledge base`, `LLM synthesis (OpenAI-compatible provider)` |
| `llm_used` | bool | |
| `researched_at` | datetime | |

Every research call persists a history record, including the full result payload.

### `GET /intel/research/history`

| Query | Default | Constraints |
| --- | --- | --- |
| `limit` | `20` | 1 – 100 |

Response `ResearchHistoryOut` → `{ items: ResearchHistoryItem[], total }`, where each item is `{ id, query, verdict, risk_score, created_at }` (newest first).

---

## ML & analytics

### `GET /ml/model`

Model card served from the in-process engine.

```json
{
  "classifier": "RandomForestClassifier",
  "anomaly_detector": "IsolationForest",
  "trained_at": "2026-12-22T15:00:00+00:00",
  "training_samples": 2560,
  "test_samples": 640,
  "classes": ["benign", "brute_force", "data_exfiltration", "lateral_movement", "malware_beacon", "port_scan", "privilege_escalation", "web_attack"],
  "metrics": {
    "accuracy": 1.0, "precision_macro": 1.0, "recall_macro": 1.0, "f1_macro": 1.0,
    "per_class": [ { "label": "benign", "precision": 1.0, "recall": 1.0, "f1": 1.0, "support": 80 } ]
  },
  "confusion_matrix": { "labels": ["benign", "…"], "matrix": [[80, 0, "…"]] },
  "feature_importances": [ { "feature": "bytes_out_mb", "label": "Outbound volume (MB)", "description": "…", "importance": 0.16 } ],
  "feature_contract": [ { "name": "failed_logins_5m", "label": "Failed logins (5m)", "description": "…", "importance": 0.07 } ],
  "anomaly": {
    "trained_on": "benign-only training rows (240+ samples)", "contamination": 0.06,
    "score_threshold": 0.5, "score_calibration": "…", "alert_threshold": 0.8
  },
  "training_policy": "Deterministic synthetic dataset generated in-process (seed=42); no persisted artefacts.",
  "library_versions": { "scikit-learn": "1.10.0", "numpy": "2.5.5" },
  "thresholds": { "ml_classifier": 0.66, "anomaly": 0.8 }
}
```

`feature_importances` is ordered by importance descending; `feature_contract` preserves the model order and adds each feature's importance.

### `GET /ml/insights`

Runtime detection analytics computed from persisted events and alerts.

| Query | Default | Constraints |
| --- | --- | --- |
| `top` | `5` | 1 – 20 (number of top anomalies to include) |

```json
{
  "events_total": 91, "anomalies": 33, "anomaly_rate": 0.3626,
  "mean_anomaly_score": 0.55, "max_anomaly_score": 0.98,
  "predicted_distribution": [ { "label": "benign", "count": 74 } ],
  "alerts_total": 18,
  "alerts_by_category": [ { "category": "brute_force", "label": "Credential Attack", "count": 5 } ],
  "alerts_by_source": [ { "source": "rule", "count": 11 } ],
  "alerts_by_severity": { "critical": 7, "high": 9, "medium": 2 },
  "alert_confidence_histogram": [ { "bucket": "0-10%", "count": 0 }, "…", { "bucket": "90-100%", "count": 12 } ],
  "top_anomalies": [ { "event": "EventOut", "top_features": [ "…" ], "summary": "…" } ],
  "thresholds": { "ml_classifier": 0.66, "anomaly": 0.8 }
}
```

---

## Endpoint summary

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Health probe (also `/health` at root) |
| `GET` | `/system/meta` | Runtime capabilities and switches |
| `GET` | `/system/overview` | Dashboard aggregates |
| `POST` | `/ingest` | Ingest + detect + correlate content |
| `GET` | `/ingest/samples` | Bundled synthetic scenarios |
| `GET` | `/ingest/batches` | Batch history |
| `GET` | `/ingest/events` | Event explorer |
| `GET` | `/ingest/events/{event_id}` | Event detail |
| `GET` | `/alerts` | Alert queue |
| `GET` | `/alerts/{alert_id}` | Alert detail |
| `PATCH` | `/alerts/{alert_id}` | Update alert status |
| `POST` | `/alerts/bulk` | Bulk status update |
| `GET` | `/incidents` | Incident queue |
| `GET` | `/incidents/{incident_id}` | Incident dossier |
| `PATCH` | `/incidents/{incident_id}` | Update incident status |
| `POST` | `/incidents/{incident_id}/investigate` | Run SOC agent |
| `GET` | `/incidents/{incident_id}/investigations` | Investigation history |
| `POST` | `/incidents/{incident_id}/report` | Generate Markdown report |
| `GET` | `/incidents/{incident_id}/reports` | Report history |
| `GET` | `/reports/{report_id}` | Report with content |
| `GET` | `/reports/{report_id}/download` | Download `.md` |
| `GET` | `/intel/indicators` | Feed indicators |
| `POST` | `/intel/indicators/sync` | Re-sync bundled feed |
| `POST` | `/intel/research` | Research workspace |
| `GET` | `/intel/research/history` | Research history |
| `GET` | `/ml/model` | Model card and feature contract |
| `GET` | `/ml/insights` | Workspace detection analytics |
