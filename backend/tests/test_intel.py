"""Threat-intelligence feed, IOC matching, NVD lookup and research tests."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import Alert, Event, ResearchRecord, ThreatIndicator
from app.services.threat_intel import (
    event_iocs,
    fetch_nvd_cve,
    load_feed_file,
    load_indicator_map,
    match_event_indicators,
    research_threat_intel,
    seed_threat_feed,
)

HASH_SHA256 = "40a1512195aa135519f2ebf3025e411708405545a15698ebed0465c2b6e8156e"


class StubLLM:
    def __init__(self, text: str | None = "LLM narrative") -> None:
        self.enabled = True
        self.text = text
        self.calls: list[dict[str, Any]] = []

    def generate(self, **kwargs: Any) -> str | None:
        self.calls.append(kwargs)
        return self.text


class DisabledLLM:
    enabled = False

    def generate(self, **kwargs: Any) -> str | None:  # pragma: no cover - never called
        raise AssertionError("disabled LLM must not be called")


# ---------------------------------------------------------------------------
# Feed management
# ---------------------------------------------------------------------------
def test_feed_file_is_synthetic_and_contains_expected_types() -> None:
    feed = load_feed_file()
    assert len(feed) == 14
    assert {item["indicator_type"] for item in feed} == {"ip", "domain", "url", "sha256", "md5"}
    for item in feed:
        assert set(item) >= {"indicator_type", "value", "threat_type", "confidence", "source", "description", "tags"}
        assert 0 <= int(item["confidence"]) <= 100
        assert item["source"] == "SentinelAI Synthetic Feed"


def test_seed_threat_feed_is_idempotent_upsert(db: Session) -> None:
    # The db fixture already seeds the feed once.
    assert int(db.scalar(select(func.count()).select_from(ThreatIndicator)) or 0) == 14
    again = seed_threat_feed(db)
    assert again == {"added": 0, "updated": 14}

    db.query(ThreatIndicator).filter(ThreatIndicator.value == "203.0.113.45").update(
        {"confidence": 1, "threat_type": "tampered"}
    )
    db.commit()
    refreshed = seed_threat_feed(db)
    assert refreshed == {"added": 0, "updated": 14}
    restored = db.scalar(select(ThreatIndicator).where(ThreatIndicator.value == "203.0.113.45"))
    assert restored is not None
    assert restored.confidence == 88
    assert restored.threat_type == "brute_force"


def test_seed_threat_feed_inserts_into_empty_database(settings: Settings) -> None:
    from app.database import Base, build_engine, build_session_factory

    engine = build_engine(settings.database_url)
    Base.metadata.create_all(engine)
    session = build_session_factory(engine)()
    try:
        assert seed_threat_feed(session) == {"added": 14, "updated": 0}
        assert seed_threat_feed(session) == {"added": 0, "updated": 14}
    finally:
        session.close()
        engine.dispose()


def test_load_indicator_map_is_keyed_by_lowercase_value(db: Session) -> None:
    indicator_map = load_indicator_map(db)
    assert len(indicator_map) == 14
    assert "c2-sync.evil" in indicator_map
    assert indicator_map["203.0.113.45"].threat_type == "brute_force"


# ---------------------------------------------------------------------------
# Event IOC extraction & matching
# ---------------------------------------------------------------------------
def test_event_iocs_combines_message_and_address_fields(db: Session) -> None:
    iocs = event_iocs(
        {
            "source_ip": "203.0.113.45",
            "dest_ip": "10.10.1.20",
            "message": f"Beacon to https://c2-sync.evil/checkin hash {HASH_SHA256}",
        }
    )
    assert "203.0.113.45" in iocs["ip"]
    assert iocs["ip"].count("203.0.113.45") == 1  # no duplicate from message + field
    assert "10.10.1.20" in iocs["ip"]
    assert "c2-sync.evil" in iocs["domain"]
    assert "https://c2-sync.evil/checkin" in iocs["url"]
    assert iocs["sha256"] == [HASH_SHA256]


def test_match_event_indicators_finds_feed_matches_without_duplicates(db: Session) -> None:
    indicator_map = load_indicator_map(db)
    matched = match_event_indicators(
        {
            "source_ip": "203.0.113.45",
            "dest_ip": "198.51.100.23",
            "message": "POST https://c2-sync.evil/upload and http://198.51.100.23/upload",
        },
        indicator_map,
    )
    values = [(item.indicator_type, item.value) for item in matched]
    assert values == [
        ("ip", "198.51.100.23"),
        ("ip", "203.0.113.45"),
        ("domain", "c2-sync.evil"),
        ("url", "http://198.51.100.23/upload"),
    ]


def test_match_event_indicators_supports_hash_and_orm_events(db: Session) -> None:
    indicator_map = load_indicator_map(db)
    event = Event(
        batch_id="batch-1",
        timestamp=datetime(2026, 3, 16, 9, 0, 0),
        source_ip="10.10.4.21",
        dest_ip="203.0.113.99",
        message=f"wget dropped payload sha256={HASH_SHA256} md5=96c462ba2978cea83bb29a35b24119e1",
    )
    matched = match_event_indicators(event, indicator_map)
    assert {(item.indicator_type, item.value) for item in matched} == {
        ("ip", "203.0.113.99"),
        ("sha256", HASH_SHA256),
        ("md5", "96c462ba2978cea83bb29a35b24119e1"),
    }


def test_match_event_indicators_ignores_clean_events(db: Session) -> None:
    indicator_map = load_indicator_map(db)
    assert (
        match_event_indicators(
            {"source_ip": "10.10.4.21", "dest_ip": "10.10.4.15", "message": "GET https://portal.contoso.example/home"},
            indicator_map,
        )
        == []
    )


# ---------------------------------------------------------------------------
# Research — deterministic assessments
# ---------------------------------------------------------------------------
def test_research_known_malicious_ip(db: Session, settings: Settings) -> None:
    result = research_threat_intel(db, "203.0.113.45", settings, use_llm=False)
    assert result["query"] == "203.0.113.45"
    assert result["verdict"] == "malicious"
    assert result["risk_score"] == 88
    assert result["llm_used"] is False
    assert result["observables"]["ip"] == ["203.0.113.45"]
    assert [item.value for item in result["local_matches"]] == ["203.0.113.45"]
    assert "matched **1** indicator(s)" in result["summary"]
    assert "`203.0.113.45` (ip, brute_force, 88% confidence)" in result["summary"]
    assert "Credential-stuffing" in result["summary"]
    assert "AI Analyst Assessment" not in result["summary"]
    assert result["sources"] == [
        "SentinelAI Built-in Threat Feed (synthetic)",
        "MITRE ATT&CK knowledge base",
    ]
    technique_ids = [item["technique_id"] for item in result["mitre_techniques"]]
    assert technique_ids[0] == "T1110"
    assert any(item["priority"] == "Immediate" for item in result["recommendations"])
    assert any(item["source"] == "brute_force" for item in result["recommendations"])
    assert isinstance(result["researched_at"], datetime)

    record = db.scalars(select(ResearchRecord)).one()
    assert record.query == "203.0.113.45"
    assert record.verdict == "malicious"
    assert record.risk_score == 88
    assert record.result["local_matches"] == ["203.0.113.45"]
    assert isinstance(record.result["researched_at"], str)


def test_research_is_case_insensitive_for_domains(db: Session, settings: Settings) -> None:
    result = research_threat_intel(db, "CHECK C2-SYNC.EVIL NOW", settings, use_llm=False)
    assert result["verdict"] == "malicious"
    assert result["risk_score"] == 97
    assert [item.value for item in result["local_matches"]] == ["c2-sync.evil"]
    assert any(item["technique_id"] == "T1071" for item in result["mitre_techniques"])
    assert any(item["source"] == "malware_beacon" for item in result["recommendations"])


def test_research_combines_multiple_indicators_and_uses_max_confidence(
    db: Session, settings: Settings
) -> None:
    result = research_threat_intel(
        db,
        "Observed 203.0.113.45 talking to c2-sync.evil and 192.0.2.77",
        settings,
        use_llm=False,
    )
    assert {item.value for item in result["local_matches"]} == {
        "203.0.113.45",
        "c2-sync.evil",
        "192.0.2.77",
    }
    assert result["risk_score"] == 97
    assert result["verdict"] == "malicious"
    assert "matched **3** indicator(s)" in result["summary"]
    # Highest-confidence match (domain, 97%) is highlighted first.
    assert "Highest-confidence match: `c2-sync.evil`" in result["summary"]
    categories = {item["source"] for item in result["recommendations"]}
    assert {"brute_force", "malware_beacon", "port_scan"} <= categories


def test_low_confidence_feed_match_is_suspicious(db: Session, settings: Settings) -> None:
    result = research_threat_intel(db, "203.0.113.140", settings, use_llm=False)
    assert result["verdict"] == "suspicious"
    assert result["risk_score"] == 76
    assert result["local_matches"][0].threat_type == "phishing"
    assert any(item["technique_id"] == "T1566" for item in result["mitre_techniques"])


def test_research_hash_indicator_and_url_indicator(db: Session, settings: Settings) -> None:
    hash_result = research_threat_intel(db, f"Sample sha256 {HASH_SHA256}", settings, use_llm=False)
    assert hash_result["verdict"] == "malicious"
    assert hash_result["risk_score"] == 94
    assert hash_result["local_matches"][0].threat_type == "malware"
    assert any(item["technique_id"] == "T1204" for item in hash_result["mitre_techniques"])
    assert any(item["source"] == "malware" for item in hash_result["recommendations"])

    url_result = research_threat_intel(db, "http://198.51.100.23/upload", settings, use_llm=False)
    assert url_result["verdict"] == "malicious"
    # URL (90%), IP (93%) and domain? IP-literal URL yields ip + url observables.
    assert url_result["risk_score"] == 93
    assert {"url", "ip"} <= set(url_result["observables"])


def test_research_unknown_external_ip_is_unknown_with_hint(db: Session, settings: Settings) -> None:
    result = research_threat_intel(db, "203.0.113.210", settings, use_llm=False)
    assert result["verdict"] == "unknown"
    assert result["risk_score"] == 15
    assert result["local_matches"] == []
    assert "No built-in threat-feed indicator matched `203.0.113.210`" in result["summary"]
    assert "Absence of a local match does not guarantee safety" in result["summary"]
    assert result["sources"] == [
        "SentinelAI Built-in Threat Feed (synthetic)",
        "MITRE ATT&CK knowledge base",
    ]


def test_research_free_text_without_indicators_is_informational(
    db: Session, settings: Settings
) -> None:
    result = research_threat_intel(db, "brute force against ssh", settings, use_llm=False)
    assert result["verdict"] == "informational"
    assert result["risk_score"] == 10
    assert result["local_matches"] == []
    assert "No indicators or CVEs were extracted" in result["summary"]
    # Keyword hints still map to MITRE techniques and pull in relevant playbooks.
    assert any(item["technique_id"] == "T1110" for item in result["mitre_techniques"])
    assert any(item["source"] == "brute_force" for item in result["recommendations"])


def test_research_counts_related_workspace_alerts_and_events(db: Session, settings: Settings) -> None:
    db.add(
        Event(
            batch_id="batch-1",
            timestamp=datetime(2026, 3, 16, 9, 0, 0),
            source_ip="203.0.113.45",
            message="Failed password for admin from 203.0.113.45",
        )
    )
    db.add(
        Alert(
            title="Credential brute force from 203.0.113.45",
            description="6 failures",
            severity="high",
            category="brute_force",
            confidence=0.9,
            source="rule",
        )
    )
    db.commit()

    result = research_threat_intel(db, "203.0.113.45", settings, use_llm=False)
    assert result["related_events"] == 1
    assert result["related_alerts"] == 1
    assert "appears in **1** ingested event(s) and **1** alert(s)" in result["summary"]

    # Every research call is recorded.
    assert int(db.scalar(select(func.count()).select_from(ResearchRecord)) or 0) == 1


def test_research_without_nvd_does_not_fetch_cves(db: Session, settings: Settings) -> None:
    result = research_threat_intel(db, "CVE-2021-44228", settings, use_llm=False)
    assert result["observables"]["cve"] == ["CVE-2021-44228"]
    assert result["cve_details"] == []
    assert result["verdict"] == "unknown"
    assert result["risk_score"] == 15
    assert "NVD API 2.0 (NIST)" not in result["sources"]


def test_research_with_nvd_details_and_high_cvss(
    db: Session, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[str, Settings]] = []

    def fake_fetch(cve_id: str, resolved_settings: Settings) -> dict[str, Any]:
        calls.append((cve_id, resolved_settings))
        return {
            "cve": cve_id,
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "description": "Remote code execution in ExampleLog.",
            "cvss_score": 9.8,
            "severity": "CRITICAL",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "weaknesses": ["CWE-502"],
            "published": "2021-12-10T10:15:09.143",
            "references": ["https://example.invalid/advisory"],
        }

    monkeypatch.setattr("app.services.threat_intel.fetch_nvd_cve", fake_fetch)
    nvd_settings = settings.model_copy(update={"nvd_enabled": True})
    result = research_threat_intel(
        db, "Investigate CVE-2021-44228 and cve-2022-0001", nvd_settings, use_llm=False
    )

    assert [call[0] for call in calls] == ["CVE-2021-44228", "CVE-2022-0001"]  # max two per query
    assert calls[0][1].nvd_enabled is True
    assert "NVD API 2.0 (NIST)" in result["sources"]
    assert result["verdict"] == "suspicious"
    assert result["risk_score"] == 98
    assert "**CVE-2021-44228** — Remote code execution in ExampleLog. CVSS base score **9.8** (CRITICAL)." in result["summary"]


def test_research_with_nvd_low_cvss_is_informational(
    db: Session, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "app.services.threat_intel.fetch_nvd_cve",
        lambda cve_id, _s: {"cve": cve_id, "description": "Minor issue.", "cvss_score": 4.3, "severity": "MEDIUM"},
    )
    result = research_threat_intel(
        db, "CVE-2024-12345", settings.model_copy(update={"nvd_enabled": True}), use_llm=False
    )
    assert result["verdict"] == "informational"
    assert result["risk_score"] == 43


def test_research_with_nvd_rate_zero_and_errors(
    db: Session, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "app.services.threat_intel.fetch_nvd_cve",
        lambda cve_id, _s: {"cve": cve_id, "error": "Live NVD lookup unavailable (timeout or network error)"},
    )
    result = research_threat_intel(
        db, "CVE-2024-0001", settings.model_copy(update={"nvd_enabled": True}), use_llm=False
    )
    assert result["verdict"] == "unknown"
    assert result["risk_score"] == 0
    assert "Live NVD lookup was unavailable for CVE-2024-0001; the assessment relies on local knowledge only." in result["summary"]
    assert "NVD API 2.0 (NIST)" in result["sources"]

    monkeypatch.setattr(
        "app.services.threat_intel.fetch_nvd_cve",
        lambda cve_id, _s: {"cve": cve_id, "description": "No score available."},
    )
    zero = research_threat_intel(
        db, "CVE-2024-0002", settings.model_copy(update={"nvd_enabled": True}), use_llm=False
    )
    assert zero["verdict"] == "unknown"
    assert zero["risk_score"] == 0


# ---------------------------------------------------------------------------
# Research — optional LLM synthesis
# ---------------------------------------------------------------------------
def test_research_appends_llm_assessment_when_available(db: Session, settings: Settings) -> None:
    llm = StubLLM("Prioritise blocking 203.0.113.45 at the perimeter.")
    result = research_threat_intel(db, "203.0.113.45", settings, llm=llm)  # type: ignore[arg-type]
    assert result["llm_used"] is True
    assert result["summary"].endswith("### AI Analyst Assessment\nPrioritise blocking 203.0.113.45 at the perimeter.")
    assert result["sources"][0] == "LLM synthesis (OpenAI-compatible provider)"
    assert len(llm.calls) == 1
    prompt = llm.calls[0]["user_prompt"]
    assert "Query: 203.0.113.45" in prompt
    assert "Deterministic assessment:" in prompt
    assert "Never" in llm.calls[0]["system_prompt"] or "never invent" in llm.calls[0]["system_prompt"]


def test_research_falls_back_when_llm_returns_nothing(db: Session, settings: Settings) -> None:
    llm = StubLLM(None)
    result = research_threat_intel(db, "203.0.113.45", settings, llm=llm)  # type: ignore[arg-type]
    assert result["llm_used"] is False
    assert "AI Analyst Assessment" not in result["summary"]
    assert result["sources"][-1] == "LLM synthesis unavailable — deterministic analysis shown"
    assert len(llm.calls) == 1


def test_research_skips_llm_when_disabled_or_not_requested(db: Session, settings: Settings) -> None:
    llm = StubLLM()
    skipped = research_threat_intel(db, "203.0.113.45", settings, use_llm=False, llm=llm)  # type: ignore[arg-type]
    assert skipped["llm_used"] is False
    assert llm.calls == []

    no_key = research_threat_intel(db, "203.0.113.45", settings, use_llm=True)
    assert no_key["llm_used"] is False
    assert "LLM synthesis" not in " ".join(no_key["sources"])


# ---------------------------------------------------------------------------
# NVD client parsing (httpx mocked, no network)
# ---------------------------------------------------------------------------
class FakeResponse:
    def __init__(self, payload: Any) -> None:
        self.payload = payload

    def raise_for_status(self) -> None:
        return None

    def json(self) -> Any:
        return self.payload


def _nvd_payload() -> dict[str, Any]:
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "descriptions": [
                        {"lang": "es", "value": "Descripcion en espanol"},
                        {"lang": "en", "value": "Example RCE vulnerability."},
                    ],
                    "published": "2024-01-02T03:04:05.000",
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "cvssData": {
                                    "baseScore": 9.8,
                                    "baseSeverity": "CRITICAL",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                }
                            }
                        ],
                        "cvssMetricV2": [{"cvssData": {"baseScore": 10.0, "baseSeverity": "HIGH"}}],
                    },
                    "weaknesses": [
                        {"description": [{"lang": "en", "value": "CWE-502"}]},
                        {"description": [{"lang": "en", "value": "CWE-20"}]},
                    ],
                    "references": [
                        {"url": "https://example.invalid/ref-1"},
                        {"url": "https://example.invalid/ref-2"},
                        {"url": "https://example.invalid/ref-3"},
                        {"url": "https://example.invalid/ref-4"},
                        {"url": "https://example.invalid/ref-5"},
                    ],
                }
            }
        ]
    }


def test_fetch_nvd_cve_parses_cvss31_preferentially(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, Any] = {}

    def fake_get(url: str, **kwargs: Any) -> FakeResponse:
        captured["url"] = url
        captured.update(kwargs)
        return FakeResponse(_nvd_payload())

    monkeypatch.setattr("app.services.threat_intel.httpx.get", fake_get)
    result = fetch_nvd_cve("CVE-2024-9999", settings)

    assert captured["url"] == settings.nvd_api_url
    assert captured["params"] == {"cveId": "CVE-2024-9999"}
    assert captured["timeout"] == settings.nvd_timeout_seconds
    assert "SentinelAI" in captured["headers"]["User-Agent"]
    assert result == {
        "cve": "CVE-2024-9999",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-9999",
        "description": "Example RCE vulnerability.",
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "weaknesses": ["CWE-502", "CWE-20"],
        "published": "2024-01-02T03:04:05.000",
        "references": [
            "https://example.invalid/ref-1",
            "https://example.invalid/ref-2",
            "https://example.invalid/ref-3",
            "https://example.invalid/ref-4",
        ],
    }


def test_fetch_nvd_cve_falls_back_to_v2_metrics(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "descriptions": [{"lang": "fr", "value": "Description sans anglais"}],
                    "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 5.0}, "baseSeverity": "MEDIUM"}]},
                }
            }
        ]
    }
    monkeypatch.setattr("app.services.threat_intel.httpx.get", lambda *a, **k: FakeResponse(payload))
    result = fetch_nvd_cve("CVE-2010-0001", settings)
    assert result["description"] == "Description sans anglais"
    assert result["cvss_score"] == 5.0
    assert result["severity"] == "MEDIUM"
    assert result["vector"] is None
    assert result["weaknesses"] == []
    assert result["references"] == []


def test_fetch_nvd_cve_handles_not_found_and_errors(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.services.threat_intel.httpx.get", lambda *a, **k: FakeResponse({"vulnerabilities": []}))
    assert fetch_nvd_cve("CVE-1999-0000", settings) == {"cve": "CVE-1999-0000", "error": "CVE not found in NVD"}

    def boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("network down")

    monkeypatch.setattr("app.services.threat_intel.httpx.get", boom)
    assert fetch_nvd_cve("CVE-1999-0001", settings) == {
        "cve": "CVE-1999-0001",
        "error": "Live NVD lookup unavailable (timeout or network error)",
    }
