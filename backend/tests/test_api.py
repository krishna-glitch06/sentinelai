"""End-to-end API tests via FastAPI's TestClient (isolated SQLite databases)."""

from __future__ import annotations

from typing import Any

import pytest

from app.core.constants import FEATURE_NAMES, SEVERITY_ORDER

API = "/api/v1"

DETAIL_KEYS = {
    "id",
    "title",
    "summary",
    "severity",
    "status",
    "confidence",
    "categories",
    "alert_count",
    "mitre_techniques",
    "iocs",
    "affected_assets",
    "first_seen",
    "last_seen",
    "created_at",
    "updated_at",
    "attack_chain",
    "alerts",
    "graph",
    "reports",
    "investigations",
}


def get_samples(client: Any) -> dict[str, dict[str, Any]]:
    response = client.get(f"{API}/ingest/samples")
    assert response.status_code == 200
    return {item["id"]: item for item in response.json()["items"]}


def ingest_sample(client: Any, sample_id: str, source: str = "pytest") -> dict[str, Any]:
    sample = get_samples(client)[sample_id]
    response = client.post(
        f"{API}/ingest",
        json={"content": sample["content"], "format": sample["format"], "source": source},
    )
    assert response.status_code == 200, response.text
    return response.json()


# ---------------------------------------------------------------------------
# Meta / health / docs
# ---------------------------------------------------------------------------
def test_root_health_and_openapi(client: Any) -> None:
    root = client.get("/")
    assert root.status_code == 200
    assert root.json() == {
        "name": "SentinelAI",
        "version": "1.0.0",
        "api": API,
        "docs": "/docs",
        "health": "/health",
    }

    for path in ("/health", f"{API}/health"):
        health = client.get(path)
        assert health.status_code == 200
        assert health.json() == {
            "status": "ok",
            "version": "1.0.0",
            "database": "ok",
            "ml_ready": True,
        }

    schema = client.get("/openapi.json")
    assert schema.status_code == 200
    info = schema.json()["info"]
    assert info["contact"]["name"] == "Krishna Thakur"
    assert info["contact"]["email"] == "25thakurkj@rbunagpur.in"
    assert info["license"]["name"] == "MIT"
    paths = schema.json()["paths"]
    for expected in (
        f"{API}/ingest",
        f"{API}/ingest/samples",
        f"{API}/ingest/events",
        f"{API}/ingest/batches",
        f"{API}/alerts",
        f"{API}/alerts/{{alert_id}}",
        f"{API}/alerts/bulk",
        f"{API}/incidents",
        f"{API}/incidents/{{incident_id}}",
        f"{API}/incidents/{{incident_id}}/investigate",
        f"{API}/incidents/{{incident_id}}/investigations",
        f"{API}/incidents/{{incident_id}}/report",
        f"{API}/incidents/{{incident_id}}/reports",
        f"{API}/reports/{{report_id}}",
        f"{API}/reports/{{report_id}}/download",
        f"{API}/intel/indicators",
        f"{API}/intel/indicators/sync",
        f"{API}/intel/research",
        f"{API}/intel/research/history",
        f"{API}/ml/model",
        f"{API}/ml/insights",
        f"{API}/system/meta",
        f"{API}/system/overview",
    ):
        assert expected in paths, expected
    assert client.get("/docs").status_code == 200


def test_meta_and_empty_overview(client: Any) -> None:
    meta = client.get(f"{API}/system/meta")
    assert meta.status_code == 200
    payload = meta.json()
    assert payload["name"] == "SentinelAI"
    assert payload["version"] == "1.0.0"
    assert payload["environment"] == "test"
    assert payload["llm_enabled"] is False
    assert payload["nvd_enabled"] is False
    assert payload["auto_seed"] is False
    assert payload["demo_seeded"] is False
    assert payload["alert_thresholds"] == {"ml_classifier": 0.66, "anomaly": 0.8}
    assert len(payload["capabilities"]) == 10

    overview = client.get(f"{API}/system/overview").json()
    assert overview["events"] == {
        "total": 0,
        "anomalies": 0,
        "anomaly_rate": 0.0,
        "mean_anomaly_score": 0.0,
    }
    assert overview["alerts"]["total"] == 0
    assert overview["alerts"]["open"] == 0
    assert overview["alerts"]["by_severity"] == {}
    assert overview["alerts"]["by_category"] == []
    assert overview["alerts"]["by_source"] == []
    assert overview["alerts"]["by_status"] == {}
    assert overview["alerts"]["by_severity_ordered"] == [
        {"key": "low", "count": 0},
        {"key": "medium", "count": 0},
        {"key": "high", "count": 0},
        {"key": "critical", "count": 0},
    ]
    assert overview["incidents"] == {
        "total": 0,
        "active": 0,
        "by_severity": {},
        "by_status": {},
        "recent": [],
    }
    assert overview["artifacts"] == {"reports": 0, "investigations": 0, "threat_indicators": 14}
    assert overview["recent_alerts"] == []


def test_samples_endpoint_lists_four_synthetic_scenarios(client: Any) -> None:
    response = client.get(f"{API}/ingest/samples")
    assert response.status_code == 200
    items = response.json()["items"]
    assert [item["id"] for item in items] == [
        "web-to-exfil",
        "recon-to-lateral",
        "beacon-to-exfil",
        "benign-baseline",
    ]
    for item in items:
        assert item["title"] and item["subtitle"] and item["description"]
        assert item["content"].strip()
        assert item["highlights"]
        assert item["format"] in {"json", "csv", "syslog", "zeek"}


def test_empty_workspace_lists_and_not_found_errors(client: Any) -> None:
    assert client.get(f"{API}/ingest/events").json() == {"items": [], "total": 0, "limit": 50, "offset": 0}
    assert client.get(f"{API}/ingest/batches").json() == {"items": [], "total": 0}
    assert client.get(f"{API}/alerts").json()["items"] == []
    assert client.get(f"{API}/incidents").json() == {"items": [], "total": 0}

    expected_404 = [
        ("get", f"{API}/alerts/alt_missing"),
        ("patch", f"{API}/alerts/alt_missing"),
        ("get", f"{API}/incidents/inc_missing"),
        ("patch", f"{API}/incidents/inc_missing"),
        ("post", f"{API}/incidents/inc_missing/investigate"),
        ("get", f"{API}/incidents/inc_missing/investigations"),
        ("post", f"{API}/incidents/inc_missing/report"),
        ("get", f"{API}/incidents/inc_missing/reports"),
        ("get", f"{API}/reports/rep_missing"),
        ("get", f"{API}/reports/rep_missing/download"),
        ("get", f"{API}/ingest/events/evt_missing"),
    ]
    for method, url in expected_404:
        kwargs = {"json": {"status": "resolved"}} if method == "patch" else {}
        response = getattr(client, method)(url, **kwargs)
        assert response.status_code == 404, (method, url, response.text)
        assert "not found" in response.json()["detail"].lower()


def test_validation_errors_return_422(client: Any) -> None:
    assert client.patch(f"{API}/alerts/alt_x", json={"status": "bogus"}).status_code == 422
    assert client.patch(f"{API}/incidents/inc_x", json={"status": "bogus"}).status_code == 422
    assert client.post(f"{API}/alerts/bulk", json={"ids": [], "status": "resolved"}).status_code == 422
    assert client.post(f"{API}/intel/research", json={"query": "a"}).status_code == 422
    assert client.post(f"{API}/ingest", json={"content": ""}).status_code == 422
    assert client.get(f"{API}/alerts?limit=0").status_code == 422


# ---------------------------------------------------------------------------
# Ingestion
# ---------------------------------------------------------------------------
def test_ingest_rejects_unusable_content(client: Any) -> None:
    blank = client.post(f"{API}/ingest", json={"content": "   \n\t ", "format": "syslog"})
    assert blank.status_code == 422
    assert blank.json()["detail"] == "No log content supplied."

    unparsable = client.post(f"{API}/ingest", json={"content": "hello world\nnot json at all", "format": "json"})
    assert unparsable.status_code == 422
    assert "No parsable events were found" in unparsable.json()["detail"]

    # Nothing was persisted.
    assert client.get(f"{API}/ingest/events").json()["total"] == 0


def test_ingest_web_scenario_returns_events_alerts_and_incident(client: Any) -> None:
    sample = get_samples(client)["web-to-exfil"]
    response = client.post(
        f"{API}/ingest",
        json={"content": sample["content"], "format": "json", "source": "pytest-upload"},
    )
    assert response.status_code == 200
    body = response.json()

    assert body["batch_id"].startswith("bat_")
    assert body["format"] == "json"
    assert body["source"] == "pytest-upload"
    assert body["message"] == "Parsed 13 event(s) from json content; raised 7 alert(s) and touched 1 incident(s)."

    stats = body["stats"]
    assert stats["lines_received"] == 13
    assert stats["events_parsed"] == 13
    assert stats["lines_skipped"] == 0
    assert stats["alerts_created"] == 7
    assert stats["incidents_created"] == 1
    assert stats["incidents_updated"] == 0
    assert stats["by_category"] == {
        "web_attack": 2,
        "brute_force": 3,
        "privilege_escalation": 1,
        "data_exfiltration": 1,
    }
    assert stats["by_predicted_label"]["web_attack"] == 2

    assert len(body["events"]) == 13
    first_event = body["events"][0]
    assert first_event["batch_id"] == body["batch_id"]
    assert set(first_event["features"]) == set(FEATURE_NAMES)
    assert 0.0 <= first_event["anomaly_score"] <= 1.0
    assert first_event["predicted_label"] in {"benign", *stats["by_predicted_label"]}
    assert first_event["explanation"]["top_features"] is not None

    assert len(body["alerts"]) == 7
    for alert in body["alerts"]:
        assert alert["id"].startswith("alt_")
        assert alert["status"] == "open"
        assert alert["incident_id"] == body["incident_ids"][0]
        assert alert["evidence"]["timestamp"]
        assert set(alert["evidence"]["features"]) == set(FEATURE_NAMES)
        assert alert["evidence"]["ml"]["predicted_label"]
        assert alert["entities"]["ips"]
        assert isinstance(alert["explanation"], dict)

    assert len(body["incident_ids"]) == 1
    assert len(body["incidents"]) == 1
    incident = body["incidents"][0]
    assert incident["id"] == body["incident_ids"][0]
    assert incident["severity"] == "critical"
    assert incident["categories"] == ["web_attack", "brute_force", "privilege_escalation", "data_exfiltration"]
    assert incident["alert_count"] == 7
    assert incident["affected_assets"]["hosts"] == ["web-01"]


def test_ingest_benign_baseline_creates_no_alerts_or_incidents(client: Any) -> None:
    body = ingest_sample(client, "benign-baseline")
    assert body["stats"]["events_parsed"] == 31
    assert body["stats"]["alerts_created"] == 0
    assert body["stats"]["incidents_created"] == 0
    assert body["alerts"] == []
    assert body["incidents"] == []
    assert body["incident_ids"] == []
    assert body["message"] == "Parsed 31 event(s) from csv content; raised 0 alert(s) and touched 0 incident(s)."

    overview = client.get(f"{API}/system/overview").json()
    assert overview["events"]["total"] == 31
    assert overview["alerts"]["total"] == 0
    assert overview["incidents"]["total"] == 0
    assert overview["events"]["anomalies"] == 0


def test_ingest_second_scenario_keeps_incidents_separate(client: Any) -> None:
    web = ingest_sample(client, "web-to-exfil")
    beacon = ingest_sample(client, "beacon-to-exfil")
    recon = ingest_sample(client, "recon-to-lateral")

    assert beacon["stats"]["events_parsed"] == 17
    assert beacon["stats"]["alerts_created"] == 3
    assert beacon["stats"]["by_category"] == {"malware_beacon": 2, "data_exfiltration": 1}
    assert recon["stats"]["events_parsed"] == 30
    assert recon["stats"]["alerts_created"] == 8
    assert recon["stats"]["by_category"] == {
        "port_scan": 3,
        "brute_force": 3,
        "privilege_escalation": 1,
        "lateral_movement": 1,
    }
    incident_ids = {web["incident_ids"][0], beacon["incident_ids"][0], recon["incident_ids"][0]}
    assert len(incident_ids) == 3
    assert client.get(f"{API}/incidents").json()["total"] == 3


def test_event_explorer_filters_and_batch_history(client: Any) -> None:
    body = ingest_sample(client, "web-to-exfil")
    batch_id = body["batch_id"]

    all_events = client.get(f"{API}/ingest/events", params={"limit": 100}).json()
    assert all_events["total"] == 13
    assert len(all_events["items"]) == 13
    timestamps = [item["timestamp"] for item in all_events["items"]]
    assert timestamps == sorted(timestamps, reverse=True)

    by_batch = client.get(f"{API}/ingest/events", params={"batch_id": batch_id}).json()
    assert by_batch["total"] == 13

    sql_events = client.get(f"{API}/ingest/events", params={"q": "UNION"}).json()
    assert sql_events["total"] >= 1
    assert all("UNION" in item["message"] for item in sql_events["items"])

    anomalies = client.get(f"{API}/ingest/events", params={"is_anomaly": True}).json()
    assert anomalies["total"] == body["stats"]["anomalies_detected"]

    web_events = client.get(f"{API}/ingest/events", params={"source_type": "web"}).json()
    assert web_events["total"] == 2

    by_label = client.get(f"{API}/ingest/events", params={"predicted_label": "data_exfiltration"}).json()
    assert by_label["total"] == 1
    assert "198.51.100.23" in by_label["items"][0]["dest_ip"]

    paged = client.get(f"{API}/ingest/events", params={"limit": 5, "offset": 10}).json()
    assert paged["total"] == 13 and len(paged["items"]) == 3

    event_id = all_events["items"][0]["id"]
    single = client.get(f"{API}/ingest/events/{event_id}")
    assert single.status_code == 200
    assert single.json()["id"] == event_id

    batches = client.get(f"{API}/ingest/batches").json()
    assert batches["total"] == 1
    item = batches["items"][0]
    assert item["batch_id"] == batch_id
    assert item["event_count"] == 13
    assert item["alerts"] == 7
    assert item["anomalies"] == body["stats"]["anomalies_detected"]
    assert item["incident_ids"] == body["incident_ids"]
    assert item["first_seen"] <= item["last_seen"]


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------
def test_alert_list_filters_search_and_pagination(client: Any) -> None:
    body = ingest_sample(client, "web-to-exfil")
    alerts = body["alerts"]

    everything = client.get(f"{API}/alerts").json()
    assert everything["total"] == 7
    assert everything["limit"] == 50 and everything["offset"] == 0

    for severity in ("high", "critical"):
        expected = sum(1 for alert in alerts if alert["severity"] == severity)
        filtered = client.get(f"{API}/alerts", params={"severity": severity}).json()
        assert filtered["total"] == expected
        assert {item["severity"] for item in filtered["items"]} == {severity}

    web = client.get(f"{API}/alerts", params={"category": "web_attack"}).json()
    assert web["total"] == 2
    assert {item["category"] for item in web["items"]} == {"web_attack"}

    ml = client.get(f"{API}/alerts", params={"source": "ml_classifier"}).json()
    expected_ml = sum(1 for alert in alerts if alert["source"] == "ml_classifier")
    assert ml["total"] == expected_ml

    linked = client.get(f"{API}/alerts", params={"incident_id": body["incident_ids"][0]}).json()
    assert linked["total"] == 7

    search = client.get(f"{API}/alerts", params={"q": "SQL injection"}).json()
    assert search["total"] == 1
    assert "SQL injection" in search["items"][0]["title"]

    search_evidence = client.get(f"{API}/alerts", params={"q": "940 MB"}).json()
    assert search_evidence["total"] >= 1

    none = client.get(f"{API}/alerts", params={"q": "definitely-not-present-xyz"}).json()
    assert none == {"items": [], "total": 0, "limit": 50, "offset": 0}

    page = client.get(f"{API}/alerts", params={"limit": 3, "offset": 2}).json()
    assert page["total"] == 7 and len(page["items"]) == 3

    single = client.get(f"{API}/alerts/{alerts[0]['id']}").json()
    assert single["id"] == alerts[0]["id"]
    assert single["explanation"]
    assert single["evidence"]


def test_alert_status_update_and_bulk_actions(client: Any) -> None:
    body = ingest_sample(client, "beacon-to-exfil")
    alert_ids = [alert["id"] for alert in body["alerts"]]

    ack = client.patch(f"{API}/alerts/{alert_ids[0]}", json={"status": "acknowledged"})
    assert ack.status_code == 200
    assert ack.json()["status"] == "acknowledged"
    assert client.get(f"{API}/alerts", params={"status": "acknowledged"}).json()["total"] == 1

    resolve = client.patch(f"{API}/alerts/{alert_ids[1]}", json={"status": "resolved"})
    assert resolve.status_code == 200 and resolve.json()["status"] == "resolved"

    bulk = client.post(
        f"{API}/alerts/bulk",
        json={"ids": [alert_ids[1], alert_ids[2], alert_ids[2]], "status": "acknowledged"},
    )
    assert bulk.status_code == 200
    payload = bulk.json()
    assert payload["updated"] == 2
    assert {item["id"] for item in payload["items"]} == {alert_ids[1], alert_ids[2]}
    assert {item["status"] for item in payload["items"]} == {"acknowledged"}

    # Re-applying the same status is idempotent.
    again = client.post(f"{API}/alerts/bulk", json={"ids": [alert_ids[1]], "status": "acknowledged"})
    assert again.status_code == 200 and again.json()["updated"] == 1

    missing = client.post(f"{API}/alerts/bulk", json={"ids": [alert_ids[0], "alt_missing"], "status": "resolved"})
    assert missing.status_code == 404
    assert "alt_missing" in missing.json()["detail"]


def test_false_positive_recomputes_incident_and_reopen_relinks_alert(client: Any) -> None:
    body = ingest_sample(client, "web-to-exfil")
    incident_id = body["incident_ids"][0]
    exfil = next(alert for alert in body["alerts"] if alert["category"] == "data_exfiltration")

    # Marking the critical exfiltration alert as a false positive detaches it and rebuilds the incident.
    marked = client.patch(f"{API}/alerts/{exfil['id']}", json={"status": "false_positive"})
    assert marked.status_code == 200
    assert marked.json()["status"] == "false_positive"
    assert marked.json()["incident_id"] is None

    detail = client.get(f"{API}/incidents/{incident_id}").json()
    assert detail["id"] == incident_id
    assert detail["alert_count"] == 6
    assert detail["categories"] == ["web_attack", "brute_force", "privilege_escalation"]
    assert "data_exfiltration" not in detail["categories"]
    assert [stage["order"] for stage in detail["attack_chain"]] == [1, 2, 3]
    assert detail["alerts"] and all(alert["id"] != exfil["id"] for alert in detail["alerts"])
    assert all(ioc["value"] != "198.51.100.23" or ioc["type"] != "ip" for ioc in detail["iocs"])

    # The incident is excluded from false-positive alerts until they are reopened.
    false_positives = client.get(f"{API}/alerts", params={"status": "false_positive"}).json()
    assert [item["id"] for item in false_positives["items"]] == [exfil["id"]]

    # Reopening the alert re-runs correlation and attaches it back to the same incident.
    reopened = client.patch(f"{API}/alerts/{exfil['id']}", json={"status": "open"})
    assert reopened.status_code == 200
    assert reopened.json()["status"] == "open"
    assert reopened.json()["incident_id"] == incident_id
    restored = client.get(f"{API}/incidents/{incident_id}").json()
    assert restored["alert_count"] == 7
    assert restored["categories"] == ["web_attack", "brute_force", "privilege_escalation", "data_exfiltration"]

    # Marking every alert as a false positive removes the incident entirely.
    everything = client.post(
        f"{API}/alerts/bulk",
        json={"ids": [alert["id"] for alert in body["alerts"]], "status": "false_positive"},
    )
    assert everything.status_code == 200
    assert everything.json()["updated"] == 7
    assert client.get(f"{API}/incidents/{incident_id}").status_code == 404
    assert client.get(f"{API}/incidents").json()["total"] == 0

    # Reopening a critical alert recreates a single-stage incident through correlation.
    credential = next(alert for alert in body["alerts"] if alert["severity"] == "critical")
    reopened_critical = client.patch(f"{API}/alerts/{credential['id']}", json={"status": "open"}).json()
    new_incident_id = reopened_critical["incident_id"]
    assert new_incident_id and new_incident_id != incident_id
    recreated = client.get(f"{API}/incidents/{new_incident_id}").json()
    assert recreated["severity"] == "critical"
    assert recreated["alert_count"] == 1
    assert recreated["categories"] == [credential["category"]]
    assert recreated["title"] == f"Critical incident: {recreated['attack_chain'][0]['short']}"


def test_incident_status_updates(client: Any) -> None:
    body = ingest_sample(client, "web-to-exfil")
    incident_id = body["incident_ids"][0]

    for status in ("investigating", "contained", "resolved", "open"):
        response = client.patch(f"{API}/incidents/{incident_id}", json={"status": status})
        assert response.status_code == 200
        assert response.json()["status"] == status
        assert response.json()["id"] == incident_id
    assert client.get(f"{API}/incidents", params={"status": "open"}).json()["total"] == 1


# ---------------------------------------------------------------------------
# Incident detail, agent & reports
# ---------------------------------------------------------------------------
def test_investigation_and_report_workflow(client: Any) -> None:
    body = ingest_sample(client, "beacon-to-exfil")
    incident_id = body["incident_ids"][0]

    detail = client.get(f"{API}/incidents/{incident_id}").json()
    assert set(detail) == DETAIL_KEYS
    assert detail["investigations"] == [] and detail["reports"] == []
    assert detail["graph"]["nodes"] and detail["graph"]["edges"]
    assert detail["reports"] == []
    assert len(detail["alerts"]) == 3
    assert detail["attack_chain"][0]["category"] == "malware_beacon"

    # Run the autonomous analyst with an explicit analyst focus.
    investigated = client.post(
        f"{API}/incidents/{incident_id}/investigate",
        json={"query": "Did the host exfiltrate customer data?", "use_llm": False},
    )
    assert investigated.status_code == 200
    investigation = investigated.json()
    assert investigation["id"].startswith("inv_")
    assert investigation["incident_id"] == incident_id
    assert investigation["status"] == "completed"
    assert investigation["query"] == "Did the host exfiltrate customer data?"
    assert investigation["llm_used"] is False
    assert len(investigation["plan"]) == 7
    assert [step["tool"] for step in investigation["steps"]] == [
        "collect_evidence",
        "threat_enrichment",
        "graph_analysis",
        "mitre_mapping",
        "threat_research",
        "hypothesis",
        "recommendations",
    ]
    assert all(step["status"] == "completed" and step["summary"] for step in investigation["steps"])
    assert investigation["recommendations"]
    assert "**Analyst focus:** Did the host exfiltrate customer data?" in investigation["conclusion"]
    assert "### AI Analyst Narrative" not in investigation["conclusion"]

    # Empty body also runs the investigation with defaults.
    default_run = client.post(f"{API}/incidents/{incident_id}/investigate")
    assert default_run.status_code == 200
    assert default_run.json()["query"] is None

    listed = client.get(f"{API}/incidents/{incident_id}/investigations")
    assert listed.status_code == 200
    assert len(listed.json()) == 2
    assert all(item["id"].startswith("inv_") for item in listed.json())

    after = client.get(f"{API}/incidents/{incident_id}").json()
    assert after["status"] == "investigating"
    assert len(after["investigations"]) == 2
    assert set(after["investigations"][0]) == {
        "id",
        "incident_id",
        "query",
        "status",
        "conclusion",
        "duration_ms",
        "llm_used",
        "created_at",
    }

    # Generate a Markdown report.
    generated = client.post(f"{API}/incidents/{incident_id}/report", json={"use_llm": False})
    assert generated.status_code == 200
    report = generated.json()
    assert report["id"].startswith("rep_")
    assert report["incident_id"] == incident_id
    assert report["format"] == "markdown"
    assert report["generated_by"] == "template"
    assert report["title"] == f"Incident Report — {detail['title']}"
    content = report["content"]
    assert content.startswith(f"# Incident Report — {detail['title']}")
    for section in (
        "## 1. Executive Summary",
        "## 3. Attack Chain",
        "## 5. Indicators of Compromise (IOCs)",
        "## 7. Detection & Explainability",
        "## 9. Autonomous Investigation",
        "## 10. Recommendations",
        "## 11. Methodology & Confidence Notes",
    ):
        assert section in content
    # The latest (default-run) investigation has no focus; the earlier explicit query is not used.
    assert "**Analyst focus for the latest investigation:**" not in content
    assert "**Autonomous investigation verdict:**" in content
    assert "AI Executive Brief" not in content

    # A subsequent report picks up the latest investigation with an analyst focus.
    focused = client.post(f"{API}/incidents/{incident_id}/investigate", json={"query": "Check egress logs"}).json()
    assert focused["query"] == "Check egress logs"
    second_report = client.post(f"{API}/incidents/{incident_id}/report").json()
    assert second_report["generated_by"] == "template"
    assert "**Analyst focus for the latest investigation:** Check egress logs" in second_report["content"]

    reports = client.get(f"{API}/incidents/{incident_id}/reports")
    assert reports.status_code == 200
    summaries = reports.json()
    assert len(summaries) == 2
    assert all("content" not in item for item in summaries)
    assert {item["id"] for item in summaries} == {report["id"], second_report["id"]}

    fetched = client.get(f"{API}/reports/{report['id']}")
    assert fetched.status_code == 200
    assert fetched.json() == report

    download = client.get(f"{API}/reports/{report['id']}/download")
    assert download.status_code == 200
    assert download.headers["content-type"].startswith("text/markdown")
    assert download.headers["content-disposition"] == (
        f'attachment; filename="sentinelai-{incident_id}-{report["id"]}.md"'
    )
    assert download.text == report["content"]

    final = client.get(f"{API}/incidents/{incident_id}").json()
    assert len(final["reports"]) == 2
    assert set(final["reports"][0]) == {"id", "incident_id", "title", "format", "generated_by", "created_at"}


# ---------------------------------------------------------------------------
# Threat intel & ML
# ---------------------------------------------------------------------------
def test_intel_endpoints(client: Any) -> None:
    indicators = client.get(f"{API}/intel/indicators", params={"limit": 250}).json()
    assert indicators["total"] == 14
    assert len(indicators["items"]) == 14
    confidences = [item["confidence"] for item in indicators["items"]]
    assert confidences == sorted(confidences, reverse=True)
    assert indicators["items"][0]["value"] == "c2-sync.evil"

    ips = client.get(f"{API}/intel/indicators", params={"indicator_type": "IP"}).json()
    assert ips["total"] == 5
    assert {item["indicator_type"] for item in ips["items"]} == {"ip"}

    search = client.get(f"{API}/intel/indicators", params={"q": "c2-sync"}).json()
    assert [item["value"] for item in search["items"]] == ["c2-sync.evil"]

    page = client.get(f"{API}/intel/indicators", params={"limit": 4, "offset": 12}).json()
    assert page["total"] == 14 and len(page["items"]) == 2

    sync = client.post(f"{API}/intel/indicators/sync")
    assert sync.status_code == 200
    assert sync.json() == {"added": 0, "updated": 14, "total": 14}

    research = client.post(f"{API}/intel/research", json={"query": "Check c2-sync.evil and 203.0.113.45"})
    assert research.status_code == 200
    result = research.json()
    assert result["query"] == "Check c2-sync.evil and 203.0.113.45"
    assert result["verdict"] == "malicious"
    assert result["risk_score"] == 97
    assert result["llm_used"] is False
    assert {item["value"] for item in result["local_matches"]} == {"c2-sync.evil", "203.0.113.45"}
    assert result["observables"]["domain"] == ["c2-sync.evil"]
    assert result["mitre_techniques"]
    assert result["recommendations"]
    assert "SentinelAI Built-in Threat Feed (synthetic)" in result["sources"]
    assert result["cve_details"] == []
    assert result["researched_at"]

    history = client.get(f"{API}/intel/research/history").json()
    assert history["total"] == 1
    item = history["items"][0]
    assert item["query"] == "Check c2-sync.evil and 203.0.113.45"
    assert item["verdict"] == "malicious"
    assert item["risk_score"] == 97
    assert set(item) == {"id", "query", "verdict", "risk_score", "created_at"}

    unknown = client.post(f"{API}/intel/research", json={"query": "203.0.113.210"}).json()
    assert unknown["verdict"] == "unknown"
    assert unknown["risk_score"] == 15
    assert unknown["llm_used"] is False
    assert client.get(f"{API}/intel/research/history").json()["total"] == 2


def test_ml_model_card_and_insights(client: Any) -> None:
    model = client.get(f"{API}/ml/model")
    assert model.status_code == 200
    info = model.json()
    assert set(info) >= {
        "classifier",
        "anomaly_detector",
        "classes",
        "feature_contract",
        "feature_importances",
        "metrics",
        "confusion_matrix",
        "training_samples",
        "test_samples",
        "thresholds",
        "training_policy",
        "trained_at",
        "library_versions",
        "anomaly",
    }
    assert info["classes"] == [
        "benign",
        "brute_force",
        "data_exfiltration",
        "lateral_movement",
        "malware_beacon",
        "port_scan",
        "privilege_escalation",
        "web_attack",
    ]
    assert len(info["feature_contract"]) == 17
    assert [item["name"] for item in info["feature_contract"]] == FEATURE_NAMES
    assert all("importance" in item for item in info["feature_contract"])
    importances = info["feature_importances"]
    assert len(importances) == 17
    assert {item["feature"] for item in importances} == set(FEATURE_NAMES)
    values = [item["importance"] for item in importances]
    assert values == sorted(values, reverse=True)
    assert sum(values) == pytest.approx(1.0, abs=1e-3)
    assert info["anomaly"]["trained_on"].startswith("benign-only training rows")
    assert info["trained_at"]
    assert info["training_samples"] > info["test_samples"] > 0
    assert set(info["metrics"]) == {"accuracy", "precision_macro", "recall_macro", "f1_macro", "per_class"}
    assert info["thresholds"] == {"ml_classifier": 0.66, "anomaly": 0.8}
    assert info["metrics"]["accuracy"] >= 0.9
    assert 0.0 <= info["metrics"]["f1_macro"] <= 1.0
    per_class = info["metrics"]["per_class"]
    assert [item["label"] for item in per_class] == info["classes"]
    assert all(item["support"] > 0 for item in per_class)
    matrix = info["confusion_matrix"]
    assert matrix["labels"] == info["classes"]
    assert len(matrix["matrix"]) == 8
    assert all(len(row) == 8 for row in matrix["matrix"])

    empty = client.get(f"{API}/ml/insights").json()
    assert empty["events_total"] == 0
    assert empty["alerts_total"] == 0
    assert empty["predicted_distribution"] == []
    assert empty["top_anomalies"] == []
    assert empty["thresholds"] == {"ml_classifier": 0.66, "anomaly": 0.8}
    assert [bucket["count"] for bucket in empty["alert_confidence_histogram"]] == [0] * 10
    assert len(empty["alert_confidence_histogram"]) == 10
    assert empty["alert_confidence_histogram"][0]["bucket"] == "0-10%"

    ingest_sample(client, "web-to-exfil")
    insights = client.get(f"{API}/ml/insights", params={"top": 3}).json()
    assert insights["events_total"] == 13
    assert insights["alerts_total"] == 7
    assert 0 < insights["anomalies"] < 13
    assert insights["anomaly_rate"] == round(insights["anomalies"] / 13, 4)
    assert 0.0 <= insights["mean_anomaly_score"] <= insights["max_anomaly_score"] <= 1.0
    assert sum(item["count"] for item in insights["predicted_distribution"]) == 13
    assert {item["label"] for item in insights["predicted_distribution"]} >= {"web_attack", "brute_force"}
    assert sum(item["count"] for item in insights["alerts_by_category"]) == 7
    assert sum(item["count"] for item in insights["alerts_by_source"]) == 7
    assert sum(insights["alerts_by_severity"].values()) == 7
    assert sum(bucket["count"] for bucket in insights["alert_confidence_histogram"]) == 7
    assert len(insights["top_anomalies"]) == 3
    top_scores = [item["event"]["anomaly_score"] for item in insights["top_anomalies"]]
    assert top_scores == sorted(top_scores, reverse=True)
    for item in insights["top_anomalies"]:
        assert item["event"]["is_anomaly"] is True
        assert item["summary"]
        assert len(item["top_features"]) <= 4


# ---------------------------------------------------------------------------
# Auto-seeded workspace
# ---------------------------------------------------------------------------
def test_seeded_workspace_boots_with_investigated_incident(seeded_client: Any) -> None:
    client = seeded_client
    meta = client.get(f"{API}/system/meta").json()
    assert meta["auto_seed"] is True
    assert meta["demo_seeded"] is True
    assert meta["environment"] == "test"

    overview = client.get(f"{API}/system/overview").json()
    assert overview["events"]["total"] == 91
    assert overview["events"]["anomalies"] == 33
    assert overview["events"]["anomaly_rate"] == 0.3626
    assert overview["alerts"]["total"] == 18
    assert overview["alerts"]["open"] == 18
    assert overview["alerts"]["by_severity"] == {"high": 10, "critical": 6, "medium": 2}
    assert overview["alerts"]["by_status"] == {"open": 18}
    assert overview["alerts"]["by_source"] == [
        {"key": "rule", "count": 11},
        {"key": "ml_classifier", "count": 5},
        {"key": "threat_intel", "count": 2},
    ]
    assert {item["key"]: item["count"] for item in overview["alerts"]["by_category"]} == {
        "port_scan": 3,
        "web_attack": 2,
        "brute_force": 6,
        "privilege_escalation": 2,
        "lateral_movement": 1,
        "malware_beacon": 2,
        "data_exfiltration": 2,
    }
    # Ordered by attack-chain stage.
    assert [item["key"] for item in overview["alerts"]["by_category"]] == [
        "port_scan",
        "web_attack",
        "brute_force",
        "privilege_escalation",
        "lateral_movement",
        "malware_beacon",
        "data_exfiltration",
    ]
    assert overview["alerts"]["by_severity_ordered"] == [
        {"key": "low", "count": 0},
        {"key": "medium", "count": 2},
        {"key": "high", "count": 10},
        {"key": "critical", "count": 6},
    ]
    assert overview["incidents"]["total"] == 3
    assert overview["incidents"]["active"] == 3
    assert overview["incidents"]["by_severity"] == {"critical": 3}
    assert overview["incidents"]["by_status"] == {"open": 2, "investigating": 1}
    assert overview["artifacts"] == {"reports": 1, "investigations": 1, "threat_indicators": 14}
    assert len(overview["recent_alerts"]) == 6
    assert len(overview["alerts"]["by_category"]) == 7
    assert sum(item["count"] for item in overview["alerts"]["by_source"]) == 18

    recent = overview["incidents"]["recent"]
    assert [item["severity"] for item in recent] == ["critical"] * 3
    assert recent[0]["confidence"] >= recent[1]["confidence"] >= recent[2]["confidence"]
    assert [item["categories"][0] for item in sorted(recent, key=lambda i: i["categories"][0])] == [
        "malware_beacon",
        "port_scan",
        "web_attack",
    ]
    total_alert_links = sum(item["alert_count"] for item in recent)
    assert total_alert_links == 18

    # The highest-confidence incident was auto-investigated and reported.
    investigated = next(item for item in recent if item["status"] == "investigating")
    assert investigated["categories"] == ["port_scan", "brute_force", "privilege_escalation", "lateral_movement"]
    detail = client.get(f"{API}/incidents/{investigated['id']}").json()
    assert set(detail) == DETAIL_KEYS
    assert len(detail["investigations"]) == 1
    assert len(detail["reports"]) == 1
    assert detail["reports"][0]["generated_by"] == "template"
    investigation = client.get(f"{API}/incidents/{investigated['id']}/investigations").json()[0]
    assert investigation["query"] is None
    assert len(investigation["steps"]) == 7
    assert investigation["llm_used"] is False
    report = client.get(f"{API}/reports/{detail['reports'][0]['id']}").json()
    assert "## 1. Executive Summary" in report["content"]
    assert "Reachability" not in report["content"]
    assert "**Autonomous investigation verdict:" in report["content"]
    assert detail["graph"]["nodes"] and detail["graph"]["edges"]
    # 8 linked alerts and the union of their entities.
    assert detail["alert_count"] == len(detail["alerts"]) == 8
    assert detail["affected_assets"]["hosts"] == ["app-03", "db-01"]
    assert detail["affected_assets"]["internal_ips"] == ["10.10.2.15"]
    ioc_values = {ioc["value"] for ioc in detail["iocs"]}
    assert ioc_values == {"192.0.2.77"}
    assert detail["mitre_techniques"]
    assert [item["technique_id"] for item in detail["mitre_techniques"]][:2] == ["T1046", "T1110"]
    assert detail["attack_chain"][0]["category"] == "port_scan"
    assert [stage["order"] for stage in detail["attack_chain"]] == [1, 2, 3, 4]

    # Other incidents were left untouched.
    for item in recent:
        if item["id"] == investigated["id"]:
            continue
        other = client.get(f"{API}/incidents/{item['id']}").json()
        assert other["status"] == "open"
        assert other["investigations"] == [] and other["reports"] == []


def test_seeded_workspace_incident_filters_and_research_context(seeded_client: Any) -> None:
    client = seeded_client
    everything = client.get(f"{API}/incidents").json()
    assert everything["total"] == 3
    assert len(everything["items"]) == 3
    severities = [SEVERITY_ORDER[item["severity"]] for item in everything["items"]]
    assert severities == sorted(severities, reverse=True)

    # List ordering: severity desc, last_seen desc.
    last_seen = [item["last_seen"] for item in everything["items"]]
    assert last_seen == sorted(last_seen, reverse=True)

    assert client.get(f"{API}/incidents", params={"status": "investigating"}).json()["total"] == 1
    assert client.get(f"{API}/incidents", params={"status": "open"}).json()["total"] == 2
    assert client.get(f"{API}/incidents", params={"severity": "critical"}).json()["total"] == 3
    assert client.get(f"{API}/incidents", params={"severity": "low"}).json()["total"] == 0

    beacon = client.get(f"{API}/incidents", params={"q": "C2 Beacon"}).json()
    assert beacon["total"] == 1
    assert beacon["items"][0]["categories"] == ["malware_beacon", "data_exfiltration"]

    paged = client.get(f"{API}/incidents", params={"limit": 2, "offset": 1}).json()
    assert paged["total"] == 3 and len(paged["items"]) == 2

    # Threat research sees the seeded workspace context.
    research = client.post(f"{API}/intel/research", json={"query": "192.0.2.77"}).json()
    assert research["verdict"] == "malicious"
    assert research["related_alerts"] == 6
    assert research["related_events"] == 25
    assert "appears in **25** ingested event(s) and **6** alert(s)" in research["summary"]

    unknown = client.post(f"{API}/intel/research", json={"query": "203.0.113.45"}).json()
    assert unknown["verdict"] == "malicious" and unknown["risk_score"] == 88
    assert unknown["related_alerts"] == 0 and unknown["related_events"] == 0

    # Ingesting a demo scenario again folds into the existing incident instead of duplicating it.
    replay = ingest_sample(client, "beacon-to-exfil", source="replay")
    assert replay["stats"]["incidents_created"] == 0
    assert replay["stats"]["incidents_updated"] == 1
    assert client.get(f"{API}/incidents").json()["total"] == 3
    # The replayed alerts join the existing beacon incident.
    existing_beacon = beacon["items"][0]
    assert replay["incident_ids"] == [existing_beacon["id"]]
    assert replay["stats"]["alerts_created"] == 3
    refreshed = client.get(f"{API}/incidents/{existing_beacon['id']}").json()
    assert refreshed["alert_count"] == 6

    # Dashboard reflects the newest activity: 18 seed alerts + 3 replayed alerts.
    overview = client.get(f"{API}/system/overview").json()
    assert overview["alerts"]["total"] == 21
    assert overview["incidents"]["total"] == 3
    assert overview["artifacts"]["investigations"] == 1
    assert overview["artifacts"]["reports"] == 1
