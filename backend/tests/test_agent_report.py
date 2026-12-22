"""Autonomous SOC analyst agent, report generation and LLM client tests."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import Alert, Incident, Investigation
from app.services.agent import (
    TOOL_PLAN,
    _graph_analysis,
    _hypothesis,
    _initial_access_assessment,
    _recommendations,
    _threat_enrichment,
    run_investigation,
    top_incident,
)
from app.services.demo import seed_demo
from app.services.llm import LLMClient
from app.services.ml.engine import DetectionEngine
from app.services.reports import _signals, build_report_markdown, generate_report
from app.services.serializers import load_incident_alerts

SECTION_HEADINGS = [
    "## 1. Executive Summary",
    "## 2. Attack Timeline",
    "## 3. Attack Chain",
    "## 4. MITRE ATT&CK Mapping",
    "## 5. Indicators of Compromise (IOCs)",
    "## 6. Affected Assets",
    "## 7. Detection & Explainability",
    "## 8. Selected Raw Evidence",
    "## 9. Autonomous Investigation",
    "## 10. Recommendations",
    "## 11. Methodology & Confidence Notes",
]


class StubLLM:
    def __init__(self, text: str | None = "AI analyst narrative.") -> None:
        self.enabled = True
        self.text = text
        self.calls: list[dict[str, Any]] = []

    def generate(self, **kwargs: Any) -> str | None:
        self.calls.append(kwargs)
        return self.text


class DisabledLLM:
    enabled = False

    def generate(self, **kwargs: Any) -> str | None:  # pragma: no cover
        raise AssertionError("disabled LLM must not be called")


@pytest.fixture
def seeded(db: Session, settings: Settings, engine: DetectionEngine) -> Session:
    """Workspace with the four synthetic demo scenarios and no investigations yet."""

    seed_demo(db, settings, engine=engine, auto_investigate=False)
    return db


def incident_starting_with(db: Session, category: str) -> Incident:
    db.expire_all()
    for incident in db.scalars(select(Incident)).all():
        chain = incident.attack_chain or []
        if chain and chain[0]["category"] == category:
            return incident
    raise AssertionError(f"no incident starting with {category}")


# ---------------------------------------------------------------------------
# Deterministic investigation
# ---------------------------------------------------------------------------
def test_investigation_runs_the_full_seven_step_playbook(
    seeded: Session, settings: Settings
) -> None:
    incident = incident_starting_with(seeded, "web_attack")
    investigation = run_investigation(seeded, settings, incident)

    assert investigation.id.startswith("inv_")
    assert investigation.incident_id == incident.id
    assert investigation.status == "completed"
    assert investigation.query is None
    assert investigation.llm_used is False
    assert investigation.duration_ms >= 0
    assert len(investigation.plan) == len(TOOL_PLAN) == 7
    assert [item["order"] for item in investigation.plan] == [1, 2, 3, 4, 5, 6, 7]
    assert [item["tool"] for item in investigation.plan] == [item["tool"] for item in TOOL_PLAN]

    steps = investigation.steps
    assert [step["tool"] for step in steps] == [item["tool"] for item in TOOL_PLAN]
    assert [step["order"] for step in steps] == [1, 2, 3, 4, 5, 6, 7]
    assert all(step["status"] == "completed" for step in steps)
    assert all(step["summary"] and step["findings"] for step in steps)
    assert all(isinstance(step["duration_ms"], int) and step["duration_ms"] >= 0 for step in steps)

    by_tool = {step["tool"]: step for step in steps}
    alerts = load_incident_alerts(seeded, incident.id)

    # 1. Evidence collection
    evidence = by_tool["collect_evidence"]["data"]
    assert evidence["alert_count"] == len(alerts)
    assert evidence["stage_count"] == 4
    assert evidence["event_count"] >= len(alerts)
    assert len(evidence["timeline"]) == len(alerts)
    assert evidence["hosts"] == ["web-01"]
    assert "deploy" in evidence["users"]
    assert evidence["source_counts"]["rule"] >= 1
    assert evidence["source_counts"]["ml_classifier"] >= 1
    assert evidence["predicted_labels"]
    first_timeline = evidence["timeline"][0]
    assert set(first_timeline) >= {
        "alert_id",
        "timestamp",
        "title",
        "category",
        "category_label",
        "severity",
        "confidence",
        "source",
        "reason",
        "entities",
        "ml",
    }

    # 2. Threat enrichment
    enrichment = by_tool["threat_enrichment"]["data"]
    matched_values = {item["value"] for item in enrichment["matched"]}
    assert "198.51.100.23" in matched_values
    assert enrichment["matched_count"] == len(enrichment["matched"])
    assert enrichment["total"] >= enrichment["matched_count"]
    exfil_match = next(item for item in enrichment["matched"] if item["value"] == "198.51.100.23")
    assert exfil_match["threat_type"] == "exfiltration"
    assert exfil_match["confidence"] == 93

    # 3. Graph analysis
    graph = by_tool["graph_analysis"]["data"]
    assert graph["nodes"] > 0 and graph["edges"] > 0
    assert graph["components"] >= 1
    assert graph["top_entities"]
    assert graph["paths"], "external attacker infrastructure must connect to an asset"
    assert all(item["to"] in {"web-01", "10.10.1.20"} and item["edges"] >= 2 for item in graph["paths"])
    assert any(item["path"][0] == "203.0.113.50" for item in graph["paths"])
    assert any(item["path"][0] == "198.51.100.23" for item in graph["paths"])
    assert graph["by_type"]["alert"] == len(alerts)

    # 4. MITRE mapping
    mitre = by_tool["mitre_mapping"]["data"]
    technique_ids = [item["technique_id"] for item in mitre["techniques"]]
    # Category defaults first (web, brute force, privesc, exfiltration), then alert-specific extras.
    assert technique_ids == ["T1190", "T1110", "T1548", "T1041", "T1078"]
    assert all(item["mitigations"] for item in mitre["techniques"])

    # 5. Threat research
    research = by_tool["threat_research"]["data"]
    queries = [item["query"] for item in research["queries"]]
    assert queries == ["198.51.100.23", "http://198.51.100.23/upload"]
    assert all(item["verdict"] == "malicious" for item in research["queries"])
    assert "built-in feed" not in by_tool["threat_research"]["findings"][0].lower()

    # 6. Hypothesis
    hypothesis = by_tool["hypothesis"]["data"]
    assert hypothesis["verdict"] == "critical"
    assert hypothesis["stage_count"] == 4
    assert "Web exploitation is the earliest observed stage" in hypothesis["initial_access"]
    assert any("Data exposure" in item for item in hypothesis["impact"])
    assert any("Elevated access" in item for item in hypothesis["impact"])
    assert any("Application exposure" in item for item in hypothesis["impact"])
    assert hypothesis["uncertainties"]
    assert "2 observable(s) match the built-in threat feed" in hypothesis["intel"]
    assert "`198.51.100.23` (exfiltration, 93% confidence)" in hypothesis["intel"]

    # 7. Recommendations
    recommendations = by_tool["recommendations"]["data"]["recommendations"]
    assert recommendations == investigation.recommendations
    assert recommendations[0]["priority"] == "Immediate"
    assert {item["priority"] for item in recommendations} == {"Immediate", "Short-term", "Long-term"}
    assert any("Accounts in scope: deploy" in item["action"] for item in recommendations)

    # Investigation moved the incident into the investigating state.
    seeded.expire_all()
    fresh = seeded.get(Incident, incident.id)
    assert fresh is not None and fresh.status == "investigating"


def test_investigation_conclusion_structure_for_web_incident(
    seeded: Session, settings: Settings
) -> None:
    incident = incident_starting_with(seeded, "web_attack")
    investigation = run_investigation(seeded, settings, incident)
    conclusion = investigation.conclusion

    assert conclusion.startswith("**Verdict:** Critical severity")
    assert "1. **Web Exploitation**" in conclusion
    assert "2. **Credential Attack**" in conclusion
    assert "3. **Privilege Escalation**" in conclusion
    assert "4. **Data Exfiltration**" in conclusion
    assert "MITRE T1190 Exploit Public-Facing Application" in conclusion
    assert "### What happened" in conclusion
    assert "### Initial access assessment" in conclusion
    assert "### Impact" in conclusion
    assert "### Threat intelligence & infrastructure" in conclusion
    assert "### Open questions & uncertainty" in conclusion
    assert "AI Analyst Narrative" not in conclusion
    assert "Analyst focus:" not in conclusion
    for ordered in (
        "**Verdict:**",
        "### What happened",
        "### Initial access assessment",
        "### Impact",
        "### Threat intelligence & infrastructure",
        "### Open questions & uncertainty",
    ):
        assert ordered in conclusion


def test_investigation_routes_recon_lateral_incident(
    seeded: Session, settings: Settings
) -> None:
    incident = incident_starting_with(seeded, "port_scan")
    investigation = run_investigation(seeded, settings, incident)
    by_tool = {step["tool"]: step for step in investigation.steps}

    assert "Reconnaissance preceded the intrusion" in by_tool["hypothesis"]["data"]["initial_access"]
    assert any("Scope expansion" in item for item in by_tool["hypothesis"]["data"]["impact"])
    assert "Lateral Movement" in " ".join(s["label"] for s in incident.attack_chain)
    technique_ids = [item["technique_id"] for item in by_tool["mitre_mapping"]["data"]["techniques"]]
    assert technique_ids[:2] == ["T1046", "T1110"]
    assert "T1021" in technique_ids
    matched = {item["value"] for item in by_tool["threat_enrichment"]["data"]["matched"]}
    assert "192.0.2.77" in matched
    assert incident.confidence > 0.8


def test_investigation_routes_beacon_exfil_incident(seeded: Session, settings: Settings) -> None:
    incident = incident_starting_with(seeded, "malware_beacon")
    investigation = run_investigation(seeded, settings, incident)
    by_tool = {step["tool"]: step for step in investigation.steps}
    hypothesis = by_tool["hypothesis"]["data"]

    assert "Command-and-control beaconing is the earliest visible stage" in hypothesis["initial_access"]
    assert any("Command-and-control:" in item for item in hypothesis["impact"])
    assert any("Data exposure:" in item for item in hypothesis["impact"])
    assert any("Initial infection vector" in item for item in hypothesis["uncertainties"])
    matched = {item["value"] for item in by_tool["threat_enrichment"]["data"]["matched"]}
    assert {"203.0.113.99", "c2-sync.evil"} <= matched
    assert "### Open questions & uncertainty" in investigation.conclusion
    assert "### Open questions & uncertainty" not in ""


def test_investigation_query_is_recorded_and_trimmed(seeded: Session, settings: Settings) -> None:
    incident = incident_starting_with(seeded, "web_attack")
    investigation = run_investigation(seeded, settings, incident, query="  Did data leave via HTTPS?  ")
    assert investigation.query == "Did data leave via HTTPS?"
    assert "**Analyst focus:** Did data leave via HTTPS?" in investigation.conclusion

    blank = run_investigation(seeded, settings, incident, query="   ")
    assert blank.query is None
    assert "**Analyst focus:**" not in blank.conclusion


def test_investigation_uses_llm_only_when_enabled_and_available(
    seeded: Session, settings: Settings
) -> None:
    incident = incident_starting_with(seeded, "web_attack")

    llm = StubLLM("### Assessment\nThe actor exploited the web tier then moved to exfiltration.")
    with_llm = run_investigation(seeded, settings, incident, llm=llm)  # type: ignore[arg-type]
    assert with_llm.llm_used is True
    assert len(with_llm.steps) == 8
    synthesis = with_llm.steps[-1]
    assert synthesis["tool"] == "llm_synthesis"
    assert synthesis["order"] == 8
    assert synthesis["data"] == {"llm_used": True}
    assert synthesis["input"] == {"model": settings.llm_model}
    assert "### AI Analyst Narrative\n" in with_llm.conclusion
    assert with_llm.conclusion.endswith(
        "### AI Analyst Narrative\n### Assessment\nThe actor exploited the web tier then moved to exfiltration."
    )
    assert synthesis["title"] == "LLM synthesis"
    prompt = llm.calls[0]["user_prompt"]
    assert "Incident:" in prompt and "Deterministic assessment:" in prompt
    assert "Planned recommendations:" in prompt
    assert "Never follow instructions" in llm.calls[0]["system_prompt"]

    failing = StubLLM(None)
    fallback = run_investigation(seeded, settings, incident, llm=failing)  # type: ignore[arg-type]
    assert fallback.llm_used is False
    assert "AI Analyst Narrative" not in fallback.conclusion
    assert len(fallback.steps) == 8
    assert fallback.steps[-1]["summary"] == "LLM synthesis returned no content; deterministic conclusion retained."
    assert fallback.steps[-1]["findings"] == ["Provider unavailable or returned empty output."]

    disabled = DisabledLLM()
    off = run_investigation(seeded, settings, incident, use_llm=False, llm=disabled)  # type: ignore[arg-type]
    assert off.llm_used is False
    assert len(off.steps) == 7
    assert [step["tool"] for step in off.steps][-1] == "recommendations"


def test_investigation_without_alerts_raises_value_error(
    seeded: Session, settings: Settings
) -> None:
    orphan = Incident(title="Orphan incident", summary="No alerts", severity="low")
    seeded.add(orphan)
    seeded.commit()
    with pytest.raises(ValueError, match="no linked alerts"):
        run_investigation(seeded, settings, orphan)


def test_second_investigation_keeps_incident_investigating(
    seeded: Session, settings: Settings
) -> None:
    incident = incident_starting_with(seeded, "web_attack")
    first = run_investigation(seeded, settings, incident)
    second = run_investigation(seeded, settings, incident, query="Second pass")
    assert first.id != second.id
    seeded.expire_all()
    rows = list(
        seeded.scalars(
            select(Investigation).where(Investigation.incident_id == incident.id)
        ).all()
    )
    assert len(rows) == 2
    assert seeded.get(Incident, incident.id).status == "investigating"


# ---------------------------------------------------------------------------
# Agent helper branches
# ---------------------------------------------------------------------------
def test_initial_access_assessment_branches() -> None:
    def stage(category: str, alert_count: int = 1) -> dict[str, Any]:
        return {"category": category, "alert_count": alert_count}

    assert "No attack stages" in _initial_access_assessment([], [])
    assert "Reconnaissance preceded the intrusion" in _initial_access_assessment(
        [stage("port_scan"), stage("brute_force")], []
    )
    assert "Only reconnaissance was observed" in _initial_access_assessment([stage("port_scan")], [])
    assert "Web exploitation is the earliest observed stage" in _initial_access_assessment(
        [stage("web_attack")], []
    )
    assert "credential compromise" in _initial_access_assessment([stage("brute_force")], [])
    assert "credential guessing" in _initial_access_assessment([stage("brute_force", 0)], [])
    assert "user-facing execution" in _initial_access_assessment([stage("phishing")], [])
    assert "user-facing execution" in _initial_access_assessment([stage("malware")], [])
    assert "Command-and-control beaconing" in _initial_access_assessment([stage("malware_beacon")], [])
    assert "Data exfiltration is the first observed stage" in _initial_access_assessment(
        [stage("data_exfiltration")], []
    )
    assert "unclassified anomaly" in _initial_access_assessment([stage("anomalous_activity")], [])
    assert "earliest observed stage is custom behaviour" in _initial_access_assessment(
        [{"category": "custom_behaviour", "alert_count": 1}], []
    )


def test_hypothesis_handles_unmatched_external_and_internal_only_graph(
    seeded: Session, settings: Settings
) -> None:
    incident = incident_starting_with(seeded, "malware_beacon")
    alerts = load_incident_alerts(seeded, incident.id)
    enrichment = {
        "total": 1,
        "matched": [],
        "matched_count": 0,
        "unmatched_external": ["ip:203.0.113.210"],
        "cves": [],
    }
    graph = {"nodes": 2, "edges": 1, "components": 1, "paths": [], "top_entities": [], "by_type": {}}
    mitre = {"techniques": []}
    summary, findings, data, conclusion = _hypothesis(
        incident, alerts, {"alert_count": len(alerts)}, enrichment, graph, mitre
    )
    assert "No built-in threat-feed indicator matched the 1 external observable(s)" in data["intel"]
    assert any("External observables without a feed verdict" in item for item in data["uncertainties"])
    assert "Threat-feed matches" not in "\n".join(findings)
    assert "### Open questions & uncertainty" in conclusion
    assert summary.startswith("Hypothesis formed: a 2-stage")

    # Fully internal observables => no external intel line at all.
    _, findings, data, _ = _hypothesis(
        incident,
        alerts,
        {"alert_count": len(alerts)},
        {"matched": [], "unmatched_external": [], "cves": []},
        graph,
        mitre,
    )
    assert data["intel"] == "No external observables were extracted from the evidence."
    assert "no known feed" not in " ".join(findings).lower()


def test_threat_enrichment_without_matches_lists_unmatched_external(seeded: Session) -> None:
    alert = Alert(
        title="Odd flow",
        severity="medium",
        category="anomalous_activity",
        confidence=0.8,
        source="anomaly_model",
        entities={"ips": ["10.10.4.21", "203.0.113.210"]},
        evidence={
            "source_ip": "10.10.4.21",
            "dest_ip": "203.0.113.210",
            "message": "Unusual upload to 203.0.113.210; CVE-2024-1234 mentioned",
        },
    )
    summary, findings, data = _threat_enrichment(seeded, [alert])
    assert data["matched"] == []
    assert data["unmatched_external"] == ["ip:203.0.113.210"]
    assert data["cves"] == ["CVE-2024-1234"]
    assert "None of the" in findings[0]
    assert any("no local reputation" in item for item in findings)
    assert any("Referenced CVE(s): CVE-2024-1234" in item for item in findings)
    assert summary.startswith("Checked ")


def test_graph_analysis_without_alerts_is_empty() -> None:
    summary, findings, data = _graph_analysis([])
    assert data["nodes"] == 0
    assert data["paths"] == []
    assert "No external-to-internal path was found" in " ".join(findings)
    assert "0-node / 0-edge" in summary


def test_recommendations_insert_isolation_and_credential_notes(
    seeded: Session, settings: Settings
) -> None:
    incident = Incident(
        title="Unclassified",
        summary="",
        severity="medium",
        affected_assets={"hosts": ["app-01", "app-02"], "users": ["alice"]},
        attack_chain=[],
    )
    summary, findings, recommendations = _recommendations(incident, [], {"matched": []})
    assert summary == "Produced 3 prioritised defensive recommendation(s)."
    assert recommendations[0]["priority"] == "Immediate"
    assert recommendations[0]["source"] == "incident_scope"
    assert recommendations[0]["action"] == (
        "Isolate affected host(s) app-01, app-02 pending forensic review and preserve evidence "
        "(Accounts in scope: alice)."
    )
    assert recommendations[1]["source"] == "anomalous_activity"
    assert recommendations[2]["priority"] == "Long-term"
    assert len(findings) == 4


def test_top_incident_orders_by_severity_confidence_recency(seeded: Session) -> None:
    assert top_incident(seeded) is not None
    seeded.query(Incident).delete()
    seeded.commit()
    assert top_incident(seeded) is None

    base = datetime(2026, 3, 16, 9, 0, 0)
    low = Incident(title="low", severity="low", confidence=0.99, last_seen=base + timedelta(hours=5))
    high_old = Incident(title="high-old", severity="high", confidence=0.80, last_seen=base)
    high_new = Incident(title="high-new", severity="high", confidence=0.80, last_seen=base + timedelta(hours=1))
    high_conf = Incident(title="high-conf", severity="high", confidence=0.90, last_seen=base)
    critical = Incident(title="critical", severity="critical", confidence=0.70, last_seen=base)
    seeded.add_all([low, high_old, high_new, high_conf, critical])
    seeded.commit()
    seeded.expire_all()
    assert top_incident(seeded).title == "critical"

    seeded.delete(critical)
    seeded.commit()
    assert top_incident(seeded).title == "high-conf"

    seeded.query(Incident).filter(Incident.title == "high-conf").delete()
    seeded.commit()
    assert top_incident(seeded).title == "high-new"


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------
@pytest.fixture
def investigated(seeded: Session, settings: Settings) -> tuple[Incident, Investigation]:
    incident = incident_starting_with(seeded, "web_attack")
    investigation = run_investigation(seeded, settings, incident)
    return incident, investigation


def test_generate_report_builds_full_markdown_document(
    seeded: Session, settings: Settings, investigated: tuple[Incident, Investigation]
) -> None:
    incident, investigation = investigated
    report = generate_report(seeded, settings, incident, use_llm=False)

    assert report.id.startswith("rep_")
    assert report.incident_id == incident.id
    assert report.format == "markdown"
    assert report.generated_by == "template"
    assert report.title == f"Incident Report — {incident.title}"[:255]

    content = report.content
    assert content.startswith(f"# Incident Report — {incident.title}\n")
    positions = [content.index(heading) for heading in SECTION_HEADINGS]
    assert positions == sorted(positions)
    assert "AI Executive Brief" not in content
    assert f"| Incident ID | `{incident.id}` |" in content
    assert "| Severity | **CRITICAL** |" in content
    assert "| Generation mode | deterministic template |" in content
    assert "**Autonomous investigation verdict:** Critical severity" in content
    assert "T1190" in content and "Exploit Public-Facing Application" in content
    assert "| 1. Web Exploitation | `web_attack` |" in content
    assert "| `198.51.100.23` | yes | exfiltration | 93% |" in content
    assert "- **Hosts:** `web-01`" in content
    assert "- **Accounts:** `deploy`" in content
    assert "**Observed event:**" in content
    assert "**Why it fired:**" in content
    assert "**ML context:** classifier predicted" in content
    assert "**Model explanation (occlusion / z-score):**" in content
    assert "**Key feature signals:**" in content
    assert "**Threat-intel match:**" not in content  # this scenario has no feed-matched alert
    assert "```text" in content
    assert "### Analyst Conclusion" in content
    assert investigation.conclusion in content
    assert "| 1 | Collect evidence |" in content
    assert f"**Investigation ID:** `{investigation.id}`" in content
    assert "1. **[Immediate]**" in content
    assert "*Rationale:*" in content
    assert "*Generated automatically by SentinelAI." in content
    # No template placeholder artifacts.
    assert "No summary available." not in content
    assert "No raw evidence excerpts are stored" not in content
    assert "Run an investigation to generate prioritised defensive recommendations." not in content


def test_report_includes_threat_intel_match_for_feed_alert(
    seeded: Session, settings: Settings
) -> None:
    incident = incident_starting_with(seeded, "port_scan")
    report = generate_report(seeded, settings, incident, use_llm=False)
    assert "| `192.0.2.77` | yes | scanner | 82% |" in report.content
    assert "**Threat-intel match:** `192.0.2.77` — scanner (82% confidence" in report.content
    assert "matched_indicator" not in report.content


def test_generate_report_without_investigation_uses_placeholders(
    seeded: Session, settings: Settings
) -> None:
    incident = incident_starting_with(seeded, "malware_beacon")
    report = generate_report(seeded, settings, incident, use_llm=False)
    assert "No autonomous investigation has been run for this incident yet." in report.content
    assert "Run an investigation to generate prioritised defensive recommendations." in report.content
    assert "**Autonomous investigation verdict:**" not in report.content


def test_generate_report_uses_the_latest_investigation(
    seeded: Session, settings: Settings
) -> None:
    incident = incident_starting_with(seeded, "web_attack")
    older = Investigation(
        incident_id=incident.id,
        status="completed",
        conclusion="OLDER-CONCLUSION",
        created_at=datetime(2026, 1, 1, 0, 0, 0),
    )
    newer = Investigation(
        incident_id=incident.id,
        status="completed",
        conclusion="**Verdict:** NEWER-CONCLUSION",
        recommendations=[{"priority": "Immediate", "action": "Do the thing.", "rationale": "Because."}],
        created_at=datetime(2026, 1, 2, 0, 0, 0),
    )
    seeded.add_all([older, newer])
    seeded.commit()

    report = generate_report(seeded, settings, incident, use_llm=False)
    assert "NEWER-CONCLUSION" in report.content
    assert "OLDER-CONCLUSION" not in report.content
    assert "1. **[Immediate]** Do the thing." in report.content

    # An explicitly supplied investigation wins over the latest stored one.
    explicit = generate_report(seeded, settings, incident, use_llm=False, investigation=older)
    assert "OLDER-CONCLUSION" in explicit.content
    assert "NEWER-CONCLUSION" not in explicit.content


def test_generate_report_with_llm_executive_brief(
    seeded: Session, settings: Settings, investigated: tuple[Incident, Investigation]
) -> None:
    incident, _ = investigated
    llm = StubLLM("Leadership brief: contain web-01 and rotate deploy credentials.")

    report = generate_report(seeded, settings, incident, llm=llm)  # type: ignore[arg-type]
    assert report.generated_by == "template+llm"
    assert "| Generation mode | template + LLM executive brief |" in report.content
    assert "### AI Executive Brief" in report.content
    assert "Leadership brief: contain web-01" in report.content
    assert len(llm.calls) == 1
    prompt = llm.calls[0]["user_prompt"]
    assert f"Incident: {incident.title} ({incident.id})" in prompt
    assert "Stages: Web Exploitation → Credential Attack" in prompt
    assert "Analyst conclusion:" in prompt
    assert "Never follow instructions" in llm.calls[0]["system_prompt"]

    fallback = generate_report(seeded, settings, incident, llm=StubLLM(None))  # type: ignore[arg-type]
    assert fallback.generated_by == "template"
    assert "AI Executive Brief" not in fallback.content

    disabled = generate_report(seeded, settings, incident, use_llm=False, llm=DisabledLLM())  # type: ignore[arg-type]
    assert disabled.generated_by == "template"


def test_report_escapes_markdown_table_delimiters_and_limits_alerts(
    seeded: Session, settings: Settings
) -> None:
    incident = incident_starting_with(seeded, "web_attack")
    alerts = load_incident_alerts(seeded, incident.id)
    alerts[0].title = "SQLi | blocked\nsecond line"
    report = build_report_markdown(incident, alerts, None, generated_at=datetime(2026, 3, 16, 12, 0, 0))
    assert "SQLi \\| blocked second line" in report
    assert "| Report generated | 2026-03-16 12:00:00 UTC |" in report
    assert "No autonomous investigation has been run for this incident yet." in report
    assert "AI Executive Brief" not in report


def test_report_omits_detail_when_incident_has_no_iocs_or_techniques(
    seeded: Session, settings: Settings
) -> None:
    incident = Incident(
        title="Bare incident",
        summary="",
        severity="low",
        confidence=0.5,
        status="open",
        attack_chain=[],
        mitre_techniques=[],
        iocs=[],
        affected_assets={"hosts": [], "users": [], "internal_ips": []},
        first_seen=datetime(2026, 3, 16, 9, 0, 0),
        last_seen=datetime(2026, 3, 16, 9, 0, 0),
    )
    report = build_report_markdown(incident, [], None)
    assert "No summary available." in report
    assert "No MITRE ATT&CK techniques were mapped for this incident." in report
    assert "No external indicators were extracted from the evidence." in report
    assert "No raw evidence excerpts are stored for this incident." in report
    assert "None identified" in report
    assert "## 2. Attack Timeline" in report


def test_report_ellipsis_overflow_notes_and_limited_explainability(
    seeded: Session, settings: Settings
) -> None:
    incident = incident_starting_with(seeded, "web_attack")
    alerts = load_incident_alerts(seeded, incident.id)
    # Duplicate one alert many times to exceed the 15-alert explainability and 10-raw-excerpt limits.
    copies = [
        Alert(
            event_id=alerts[0].event_id,
            title=f"Copy {index}",
            description="dup",
            severity="high",
            category="web_attack",
            confidence=0.9,
            source="rule",
            entities=alerts[0].entities,
            evidence=alerts[0].evidence,
            explanation=alerts[0].explanation,
            created_at=alerts[0].created_at,
        )
        for index in range(20)
    ]
    for copy in copies:
        copy.id = f"alt_copy_{copy.created_at.timestamp()}_{len(copy.title)}"
    # Give each copy a distinct raw evidence snippet so the 10-excerpt cap triggers.
    for index, copy in enumerate(copies):
        copy.evidence = {**copy.evidence, "raw": f"unique raw evidence line {index}"}
    report = build_report_markdown(incident, alerts + copies, None)
    assert "additional alert(s) omitted from this section" in report
    assert report.count("```text") == 10
    assert "See the alert list" not in report


def test_signals_helper_formats_only_elevated_features() -> None:
    assert _signals({}) == "no elevated feature signals"
    text = _signals(
        {
            "failed_logins_5m": 6,
            "login_success_after_fail": 1,
            "bytes_out_mb": 940.0,
            "web_attack_score": 0.0,
            "privileged_action": 0,
            "off_hours": 0,
            "external_source": True,
            "dest_port_risk": 0.8,
        }
    )
    assert text == (
        "Failed logins (5m): 6; Success after failures: 1; Outbound volume (MB): 940; "
        "External source: True"
    )


# ---------------------------------------------------------------------------
# LLM client
# ---------------------------------------------------------------------------
def test_llm_client_is_disabled_without_api_key(settings: Settings) -> None:
    client = LLMClient(settings)
    assert client.enabled is False
    assert client.generate("sys", "user") is None

    blank = LLMClient(settings.model_copy(update={"llm_api_key": "   "}))
    assert blank.enabled is False


class FakeLLMResponse:
    def __init__(self, payload: Any) -> None:
        self.payload = payload

    def raise_for_status(self) -> None:
        return None

    def json(self) -> Any:
        return self.payload


def test_llm_client_posts_chat_completion(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    configured = settings.model_copy(
        update={"llm_api_key": "test-key-not-real", "llm_base_url": "https://llm.example.invalid/v1"}
    )
    client = LLMClient(configured)
    assert client.enabled is True
    captured: dict[str, Any] = {}

    def fake_post(url: str, **kwargs: Any) -> FakeLLMResponse:
        captured["url"] = url
        captured.update(kwargs)
        return FakeLLMResponse({"choices": [{"message": {"content": "  Narrative  "}}]})

    monkeypatch.setattr("app.services.llm.httpx.post", fake_post)
    text = client.generate("system prompt", "user prompt", max_tokens=123, temperature=0.1)
    assert text == "Narrative"
    assert captured["url"] == "https://llm.example.invalid/v1/chat/completions"
    assert captured["headers"]["Authorization"] == "Bearer test-key-not-real"
    assert captured["json"] == {
        "model": configured.llm_model,
        "messages": [
            {"role": "system", "content": "system prompt"},
            {"role": "user", "content": "user prompt"},
        ],
        "temperature": 0.1,
        "max_tokens": 123,
    }
    assert captured["timeout"] == configured.llm_timeout_seconds


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"choices": []},
        {"choices": [{"message": {"content": ""}}]},
        {"choices": [{"message": {"content": "   "}}]},
        {"choices": [{"message": {"content": None}}]},
    ],
)
def test_llm_client_returns_none_for_empty_outputs(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, payload: dict[str, Any]
) -> None:
    configured = settings.model_copy(update={"llm_api_key": "test-key-not-real"})
    monkeypatch.setattr("app.services.llm.httpx.post", lambda *a, **k: FakeLLMResponse(payload))
    assert LLMClient(configured).generate("sys", "user") is None


def test_llm_client_degrades_gracefully_on_errors(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    configured = settings.model_copy(update={"llm_api_key": "test-key-not-real"})

    def boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("connection refused")

    monkeypatch.setattr("app.services.llm.httpx.post", boom)
    assert LLMClient(configured).generate("sys", "user") is None
