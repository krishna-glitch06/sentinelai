# Detection Engine

> Part of SentinelAI — developed by **Krishna Thakur** · [25thakurkj@rbunagpur.in](mailto:25thakurkj@rbunagpur.in)

The detection engine turns raw logs and network flows into explained, deduplicated alerts and correlated incidents. It combines four complementary signal sources:

1. **Deterministic rules** — high-precision behavioural signatures.
2. **Threat-feed matching** — known synthetic IOCs observed in event fields or messages.
3. **Supervised ML classifier** — a RandomForest over a 17-feature event contract (8 classes).
4. **Unsupervised anomaly detector** — an IsolationForest trained on benign rows that surfaces unknown behaviour.

All four run for every batch inside `services/pipeline.py`. Feature extraction, models and correlation are deterministic for a given input.

## 1. Parsing

`services/parsers.py` normalizes four input shapes into a common event dictionary. `format: "auto"` (default) detects the format:

| Format | Detection | Notes |
| --- | --- | --- |
| `syslog` | Classic `Mon DD HH:MM:SS host process[pid]: message` or ISO-prefixed syslog lines | Recognises SSH/sudo/su/pkexec/cron style auth and privilege messages; extracts user, source IP, action and severity hints from text. |
| `json` | One JSON object per line (JSON Lines) | Flexible field aliases (`ts`/`time`/`@timestamp`, `src_ip`/`source_ip`, `dst_ip`/`dest_ip`, etc.); unknown fields preserved in `raw`. |
| `csv` | Header row + comma-separated rows | Network-flow and structured-log columns are mapped by alias; timestamps may be ISO, epoch seconds/ms or classic syslog. |
| `zeek` | `#fields` / `#types` header, tab-separated `conn.log` | Maps `ts`, `id.orig_h`, `id.resp_h`, `id.resp_p`, `proto`, `orig_bytes`, `resp_bytes`, `duration`, `conn_state`, etc. |

**Normalized event fields:** `timestamp` (naive UTC), `source_type`, `host`, `user`, `source_ip`, `dest_ip`, `dest_port`, `protocol`, `process`, `action`, `bytes_in`, `bytes_out`, `duration_sec`, `message`, `raw`, `severity_hint`.

Malformed lines are skipped and counted (`lines_skipped`); an input with zero parsable events is rejected with `IngestError` → HTTP 422.

## 2. Feature engineering — the 17-feature contract

`services/features.py` computes one vector per event, in chronological order, using 5-minute trailing windows keyed by source IP. Order is defined by `FEATURE_NAMES` in `core/constants.py` and **must not change without retraining** (it is the model contract).

| # | Feature | Description |
| --- | --- | --- |
| 1 | `failed_logins_5m` | Failed authentication attempts from the same source IP in the trailing 5-minute window. |
| 2 | `login_success_after_fail` | `1` when a successful login follows ≥ 3 failed attempts from the same source within 5 minutes. |
| 3 | `distinct_dest_ports_5m` | Unique destination ports contacted by the source IP in 5 minutes. |
| 4 | `distinct_destinations_5m` | Unique destination hosts contacted by the source IP in 5 minutes. |
| 5 | `connection_count_5m` | Connections from the source IP to the same destination in 5 minutes. |
| 6 | `bytes_out_mb` | Megabytes sent by the event. |
| 7 | `bytes_in_mb` | Megabytes received by the event. |
| 8 | `out_in_ratio` | Outbound / inbound byte ratio, clipped to 100. |
| 9 | `duration_sec` | Session or flow duration in seconds. |
| 10 | `dest_port_risk` | Prior risk weight for the destination port (database, RDP, SMB, Telnet, Redis score highest; see `PORT_RISK`). |
| 11 | `privileged_action` | `1` when the event records a privileged command or privilege change (`sudo`, `su`, `pkexec`, `runas`, `doas`, privileged actions). |
| 12 | `suspicious_process_score` | Heuristic score for abuse-associated process/command patterns (e.g. `mimikatz`, `psexec`, encoded PowerShell, `wmic`, `ncat`, `procdump`, `reg save`, `vssadmin`, `chmod +s`, base64 pipes). Values accumulate (0.5 for moderate, 1.0+ for strong indicators). |
| 13 | `web_attack_score` | Heuristic score for SQLi, XSS, JNDI/LDAP injection, path traversal/LFI, command injection and scanner user-agents (≥ 0.6 for a clear signature, higher for multiple). |
| 14 | `off_hours` | `1` when the event occurred outside 06:00–22:00 UTC. |
| 15 | `external_source` | `1` when `source_ip` is a public (non-private) address. Documentation ranges count as external for realism. |
| 16 | `auth_failure_ratio_5m` | Share of authentication events from the source IP that failed in 5 minutes. |
| 17 | `unique_users_5m` | Distinct usernames targeted from the source IP in 5 minutes. |

Rolling state resets per batch; features are stored rounded on the event (`events.features`) for auditability and are recomputed on every ingest.

## 3. Machine learning

### 3.1 Training data

`services/ml/synthetic.py` generates a reproducible synthetic corpus in-process: `320` rows per class × 8 classes = **2,560 rows**, split 75/25 with stratification (`seed=42`) into **1,920 train / 640 hold-out rows**. Each class generator encodes transparent domain assumptions in feature space (for example, port scans have 12–90 distinct destination ports and tiny byte volumes; brute force has 6–40 failures in 5 minutes; exfiltration has large outbound volume with high out/in ratio). Benign rows include realistic noise: occasional privileged commands, random off-hours activity, external sources and small volumes.

The dataset is intentionally synthetic and auditable. It bootstraps a working, explainable pipeline; it is **not** a claim of real-world accuracy. `scripts/train_models.py` prints the model card and can be extended to train on customer-supplied labelled data.

### 3.2 Classifier

`RandomForestClassifier(n_estimators=200, max_depth=12, min_samples_leaf=2, class_weight="balanced", random_state=42)`.

Classes (alphabetical, as returned by the API):

`benign`, `brute_force`, `data_exfiltration`, `lateral_movement`, `malware_beacon`, `port_scan`, `privilege_escalation`, `web_attack`

> `web_attack`, `phishing`, `malware` and `anomalous_activity` are valid **alert** categories, but only the eight classes above are classifier outputs. Phishing/malware alerts come from threat-feed hits; `anomalous_activity` comes from the anomaly detector.

### 3.3 Anomaly detector

`IsolationForest(n_estimators=200, contamination=0.06, random_state=42)` is fit on **benign training rows only**.

- Raw score: `-decision_function(x)`.
- Calibration: `score = sigmoid((raw - q95_benign) / max(std_benign, 0.02))`, where `q95_benign` is the 95th percentile of raw scores on benign training rows. Scores land in `[0, 1]`, centred so benign training data sits around 0.5.
- `is_anomaly` is true when `raw > 0` (the IsolationForest decision boundary).
- An **anomaly alert** is raised only when all of the following hold: `is_anomaly` is true, the classifier predicted `benign`, `anomaly_score >= SENTINEL_ANOMALY_ALERT_THRESHOLD` (default `0.80`), and no anomaly alert has been raised for the same primary entity in this batch.

### 3.4 Alert thresholds

| Source | Rule | Default |
| --- | --- | --- |
| `ml_classifier` | `predicted_label != "benign"` and `classifier_confidence >= SENTINEL_ML_ALERT_THRESHOLD` | `0.66` |
| `anomaly_model` | as above | `0.80` |
| `rule` | rule predicate (table below) | — |
| `threat_intel` | event references a feed indicator | — |

ML classifier alerts use the category's base severity (`medium` becomes `high` when confidence ≥ 0.90), and are suppressed when a rule already raised the same category for the same event or when the same `(label, entity)` was already alerted in the batch.

### 3.5 Explainability

Every event and alert carries an explanation object:

- **Attacking predictions (classifier):** *occlusion attribution* — each feature is reset to the median benign training profile one at a time and the drop in the predicted class probability is recorded (`impact`, `impact_kind: "probability_delta"`). Up to five top contributors are returned with value, baseline, impact and direction.
- **Benign predictions:** *z-score deviation* from the benign training mean/std identifies the features furthest from normal (`impact_kind: "z_score"`), which explains anomaly scores.
- **Rule alerts:** the exact predicate (`evidence.reason`, e.g. `failed_logins_5m >= 6`), the full 17-feature vector, key feature values, and the ML context (classifier label/confidence + anomaly score + summary) are embedded even when the ML source did not alert separately.
- **Threat-intel alerts:** the matched indicator object (type, value, threat type, confidence, source, description).
- **Model-level:** global RandomForest feature importances, per-class precision/recall/F1, confusion matrix and the full feature contract are served by `GET /api/v1/ml/model` and displayed in **ML Insights**.

Example explanation summary:

> Classifier predicts Data Exfiltration with 100% confidence. Strongest contributors: outbound volume (mb) (96 vs baseline 1.2), outbound / inbound ratio (61 vs baseline 1.4), destination port risk (0.4 vs baseline 0.45). Anomaly score 0.91.

## 4. Detection rules

`services/rules.py` evaluates each chronologically sorted batch. Burst rules fire once per entity per batch at the threshold crossing to prevent alert floods.

| Rule (category) | Predicate | Severity | Confidence | MITRE |
| --- | --- | --- | --- | --- |
| Credential brute force / password spraying (`brute_force`) | `failed_logins_5m >= 6` | `high`; `critical` when `unique_users_5m >= 5` (spraying) | 0.90 | T1110 · T1110.003 |
| Credential compromise (`brute_force`) | `login_success_after_fail == 1` (success after ≥ 3 failures in 5 min) | `critical` | 0.92 | T1078 Valid Accounts |
| Network port scan (`port_scan`) | `distinct_dest_ports_5m >= 12` | `high` if ≥ 2 destinations else `medium` | 0.90 | T1046 |
| Web exploitation (`web_attack`) | `web_attack_score >= 0.6`; label refined from the payload (SQL injection, XSS, JNDI/LDAP injection, path traversal/LFI, command injection, automated scanning) | `high` | 0.90 (≥ 1.0 score) / 0.80 | T1190 |
| Privileged command execution (`privilege_escalation`) | `privileged_action == 1` and `suspicious_process_score >= 0.5` | `high` | 0.88 | T1548 |
| Suspicious process execution (`privilege_escalation`) | `suspicious_process_score >= 1.0` and not a `web_request` | `high` | 0.84 | T1059 |
| Large outbound transfer (`data_exfiltration`) | `bytes_out_mb >= 50` and `out_in_ratio >= 3` | `critical` | 0.93 | T1041 |
| Lateral movement (`lateral_movement`) | one account successfully authenticates to ≥ 3 distinct hosts within 10 minutes | `high` | 0.86 | T1021 |
| Threat-feed hit (`threat_intel`) | event field or message references a feed indicator; skipped if a rule already raised the same category for that event | `critical` for exfiltration or ≥ 90 confidence C2/malware; `high` / `medium` otherwise | feed confidence clamped to 0.60–0.99 | mapped from `threat_type` |

Web label detection is URL-decoded before matching, so encoded payloads such as `%27%20UNION%20SELECT` are classified correctly.

## 5. Alert correlation & attack-chain reconstruction

`services/correlation.py` turns alerts into incidents:

1. **Eligible alerts:** all alerts whose status is not `false_positive`.
2. **Entity extraction:** graph-linkable keys from `alert.entities` — external/internal IPs, accounts, hosts, domains and hashes (normalized lowercase).
3. **Graph construction:** alerts sharing an entity key are linked with an edge when they fall within the correlation window (`SENTINEL_CORRELATION_WINDOW_MINUTES`, default **1440 minutes / 24 h**). Connected components are alert clusters.
4. **Qualification:** a cluster becomes an incident when it has **≥ 2 distinct attack categories** and ≥ 2 alerts, **or** contains any `critical` alert. Single-source, single-category alerts remain standalone alerts.
5. **Create / update / merge:** if a cluster touches existing incidents, their alerts, investigations and reports are consolidated into the oldest surviving incident and the duplicates are deleted. Alert membership is updated and incident fields are recomputed. A `resolved` incident reopens when new alerts merge into it.
6. **Derived incident fields** (`_apply_incident_fields` / `build_incident_graph`):
   - **Severity:** highest alert severity.
   - **Confidence:** blends the strongest and average alert confidence (rounded).
   - **Attack chain:** one stage per category, ordered by taxonomy stage order (port scan → web attack/phishing → brute force → privilege escalation → lateral movement / malware → C2 beacon → exfiltration), with stage order, label, tactic, technique, alert count, severity and first/last seen.
   - **Title / summary:** generated from the ordered stages (e.g. "Multi-stage attack: Web Attack → Brute Force → Privilege Escalation → Data Exfiltration").
   - **MITRE techniques:** unique techniques from alerts, enriched from the technique catalog.
   - **IOCs:** external IPs, domains, URLs and hashes extracted from alert evidence, annotated with feed match status, threat type, confidence and source.
   - **Affected assets:** hosts, users and internal IPs referenced by the alerts.
   - **Entity graph:** typed nodes (alert, source IP, external/internal IP, host, user, domain) and edges (`triggered_by`, `source_of`, `targets`, `logged_into`, `contacts`, `mentioned_in`), with node degree computed for the UI.
7. **Triage recomputation:** marking an alert as `false_positive` detaches it and calls `recompute_incident()`, which rebuilds incident fields from the remaining alerts or deletes the incident if none remain. Other status changes trigger re-correlation so new clusters can form.

The seeded workspace produces three critical incidents from four batches (the benign batch yields none):

| Incident | Alerts | Stages | Confidence |
| --- | --- | --- | --- |
| Multi-stage attack: C2 Beacon → Data Exfiltration | 3 | C2 Beacon (2), Data Exfiltration (1) | 0.92 |
| Multi-stage attack: Port Scan → Brute Force → Privilege Escalation → Lateral Movement | 8 | 4 stages | 0.96 |
| Multi-stage attack: Web Attack → Brute Force → Privilege Escalation → Data Exfiltration | 7 | 4 stages | 0.93 |

## 6. Threat-intelligence matching & research

- **Feed:** `backend/app/data/threat_feed.json` ships 14 synthetic indicators (IPs, domains, URLs, file hashes, a CVE mapping and behaviour tags) using documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and `.evil` domains. `seed_threat_feed()` upserts by `(indicator_type, value)`.
- **On ingest:** `match_event_indicators()` checks extracted IOCs from event fields against the loaded indicator map; hits become `threat_intel` alerts (or are skipped when a behavioural rule already covers the event/category).
- **Research workspace:** extracts IPs, domains, URLs, hashes and CVE IDs from the query, matches the local feed, optionally fetches CVE details from the NVD API 2.0 (falling back to a built-in CVE knowledge base such as CVE-2021-44228), counts related alerts/events in the workspace, maps MITRE techniques from feed types, categories and query keywords, merges defensive recommendations, and optionally appends an LLM assessment.

**Verdict & risk score logic**

| Condition | Verdict | Risk score |
| --- | --- | --- |
| Local feed matches | `malicious` if max confidence ≥ 80, else `suspicious` | max feed confidence |
| No feed match, CVE details available | `suspicious` if max CVSS ≥ 7.0, else `informational` | round(CVSS × 10) |
| Observable present, no match | `unknown` | 15 |
| Free-text question | `informational` | 10 |

## 7. Model card & evaluation

Reproduce with:

```bash
cd backend
uv run python scripts/train_models.py          # human-readable model card
uv run python scripts/train_models.py --json   # machine-readable
```

Expected output for the shipped configuration (`seed=42`, 320 samples/class):

| Metric | Value |
| --- | --- |
| Training rows | 2,560 (1,920 train / 640 hold-out, stratified 75/25) |
| Hold-out accuracy | 1.0000 |
| Macro precision / recall / F1 | 1.0000 / 1.0000 / 1.0000 |
| Classes | 8 |
| Anomaly detector | IsolationForest on benign rows, contamination 6 %, calibrated scores |
| Feature contract | 17 features |
| Persisted artefacts | none — trained in-process at startup |

**Interpreting the perfect scores.** The synthetic generators draw each class from well-separated feature distributions, so a 200-tree forest separates them cleanly on hold-out data. This validates the *plumbing* (feature contract → model → explanation → alert → incident) and gives a reproducible baseline; it says nothing about detection quality on real telemetry. Real deployments must retrain on labelled environment data, report honest per-class metrics, and expect overlaps (for example, benign admin scripts that look like privilege escalation).

## 8. Known limitations

- **Synthetic training distribution.** Class boundaries reflect encoded assumptions; novel real-world variants may be misclassified or fall to the anomaly detector.
- **Per-batch rolling windows.** Feature state resets at each ingest batch; long-running stateful baselining across batches is a production extension.
- **Synthetic identifiers.** External/internal classification treats documentation ranges as external for realism; hashes and `.evil` domains are non-functional placeholders.
- **Heuristic process/web scores.** Keyword and pattern matching is intentionally transparent and can be evaded by obfuscation not covered by the patterns.
- **Model lifecycle.** Models are retrained at every process start; there is no persistence, versioning or drift monitoring yet.
- **NVD rate limits.** Live CVE lookups are best-effort with a short timeout; results fall back to built-in knowledge when offline.

## 9. Production retraining path

1. Export labelled events (using incident dispositions and false-positive feedback) in the 17-feature contract.
2. Fit the classifier and anomaly detector on that data, evaluate with time-based splits and report per-class precision/recall plus calibration.
3. Persist model artefacts with a version and feature-contract hash; load them at startup instead of training in-process.
4. Monitor drift and alert quality; periodically re-evaluate thresholds (`SENTINEL_ML_ALERT_THRESHOLD`, `SENTINEL_ANOMALY_ALERT_THRESHOLD`).
5. Keep rules and threat-feed matching as independent, explainable safety nets.
