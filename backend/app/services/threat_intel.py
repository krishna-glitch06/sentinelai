"""Threat-intelligence services: synthetic feed, IOC matching, CVE lookup and research briefs."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.text import extract_iocs, flatten_iocs
from app.core.utils import utcnow
from app.models import Alert, Event, ResearchRecord, ThreatIndicator
from app.services.knowledge import (
    THREAT_TYPE_TO_CATEGORY,
    recommendations_for,
    techniques_for_categories,
    techniques_for_keywords,
    techniques_for_threat_types,
)
from app.services.llm import LLMClient

logger = logging.getLogger("sentinelai.intel")

FEED_PATH = Path(__file__).resolve().parent.parent / "data" / "threat_feed.json"

# Technique -> category used to pick defensive playbooks from a keyword-only query.
_TECHNIQUE_TO_CATEGORY = {
    "T1046": "port_scan",
    "T1190": "web_attack",
    "T1110": "brute_force",
    "T1110.003": "brute_force",
    "T1078": "brute_force",
    "T1548": "privilege_escalation",
    "T1021": "lateral_movement",
    "T1071": "malware_beacon",
    "T1041": "data_exfiltration",
    "T1566": "phishing",
    "T1204": "malware",
}


# ---------------------------------------------------------------------------
# Feed management
# ---------------------------------------------------------------------------
def load_feed_file() -> list[dict[str, Any]]:
    if not FEED_PATH.exists():
        return []
    with FEED_PATH.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    return data if isinstance(data, list) else []


def seed_threat_feed(db: Session) -> dict[str, int]:
    """Upsert built-in indicators into the database. Returns counts."""

    added = 0
    updated = 0
    now = utcnow()
    for entry in load_feed_file():
        indicator_type = str(entry["indicator_type"]).lower()
        value = str(entry["value"])
        existing = db.scalar(
            select(ThreatIndicator).where(
                ThreatIndicator.indicator_type == indicator_type,
                func.lower(ThreatIndicator.value) == value.lower(),
            )
        )
        if existing is None:
            db.add(
                ThreatIndicator(
                    indicator_type=indicator_type,
                    value=value,
                    threat_type=str(entry.get("threat_type", "unknown")),
                    confidence=int(entry.get("confidence", 50)),
                    source=str(entry.get("source", "SentinelAI Synthetic Feed")),
                    description=str(entry.get("description", "")),
                    tags=list(entry.get("tags", [])),
                    first_seen=now,
                    last_seen=now,
                )
            )
            added += 1
        else:
            existing.threat_type = str(entry.get("threat_type", existing.threat_type))
            existing.confidence = int(entry.get("confidence", existing.confidence))
            existing.source = str(entry.get("source", existing.source))
            existing.description = str(entry.get("description", existing.description))
            existing.tags = list(entry.get("tags", existing.tags))
            existing.last_seen = now
            updated += 1
    db.commit()
    return {"added": added, "updated": updated}


def load_indicator_map(db: Session) -> dict[str, ThreatIndicator]:
    """Map lower-cased indicator values to ORM objects for fast batch matching."""

    indicators = db.scalars(select(ThreatIndicator)).all()
    return {item.value.lower(): item for item in indicators}


# ---------------------------------------------------------------------------
# Event matching
# ---------------------------------------------------------------------------
def event_iocs(event: dict[str, Any] | Any) -> dict[str, list[str]]:
    """Extract all observables from a normalized event dict or ORM Event."""

    def get(key: str) -> Any:
        if isinstance(event, dict):
            return event.get(key)
        return getattr(event, key, None)

    text = str(get("message") or "")
    iocs = extract_iocs(text)
    for key in ("source_ip", "dest_ip"):
        value = get(key)
        if value and value not in iocs["ip"]:
            iocs["ip"].append(str(value))
    return iocs


def match_event_indicators(event: dict[str, Any] | Any, indicator_map: dict[str, ThreatIndicator]) -> list[ThreatIndicator]:
    """Return feed indicators referenced by an event's fields or message."""

    iocs = event_iocs(event)
    matched: list[ThreatIndicator] = []
    seen: set[str] = set()
    for item in flatten_iocs(iocs):
        if item["type"] not in {"ip", "domain", "url", "sha256", "sha1", "md5"}:
            continue
        indicator = indicator_map.get(item["value"].lower())
        if indicator and indicator.id not in seen:
            seen.add(indicator.id)
            matched.append(indicator)
    return matched


# ---------------------------------------------------------------------------
# Live CVE lookup (NVD API 2.0)
# ---------------------------------------------------------------------------
def fetch_nvd_cve(cve_id: str, settings: Settings) -> dict[str, Any]:
    """Fetch CVE metadata from NVD. Returns an error dict when unavailable."""

    try:
        response = httpx.get(
            settings.nvd_api_url,
            params={"cveId": cve_id},
            headers={"User-Agent": "SentinelAI/1.0 (threat-intelligence research)"},
            timeout=settings.nvd_timeout_seconds,
        )
        response.raise_for_status()
        payload = response.json()
        vulnerabilities = payload.get("vulnerabilities") or []
        if not vulnerabilities:
            return {"cve": cve_id, "error": "CVE not found in NVD"}
        cve = vulnerabilities[0].get("cve", {})
        descriptions = cve.get("descriptions") or []
        description = next(
            (item.get("value", "") for item in descriptions if item.get("lang") == "en"),
            descriptions[0].get("value", "") if descriptions else "",
        )
        metrics = cve.get("metrics") or {}
        cvss_score: float | None = None
        severity: str | None = None
        vector: str | None = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
            entries = metrics.get(key) or []
            if entries:
                cvss_data = entries[0].get("cvssData", {})
                cvss_score = cvss_data.get("baseScore")
                severity = cvss_data.get("baseSeverity") or entries[0].get("baseSeverity")
                vector = cvss_data.get("vectorString")
                break
        weaknesses = []
        for weak in cve.get("weaknesses") or []:
            for desc in weak.get("description") or []:
                value = desc.get("value")
                if value and value not in weaknesses:
                    weaknesses.append(value)
        references = [ref.get("url") for ref in (cve.get("references") or []) if ref.get("url")][:4]
        return {
            "cve": cve_id,
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "description": description,
            "cvss_score": cvss_score,
            "severity": severity,
            "vector": vector,
            "weaknesses": weaknesses,
            "published": cve.get("published"),
            "references": references,
        }
    except Exception as exc:  # noqa: BLE001 - external service; degrade gracefully
        logger.warning("NVD lookup failed for %s: %s", cve_id, type(exc).__name__)
        return {"cve": cve_id, "error": "Live NVD lookup unavailable (timeout or network error)"}


# ---------------------------------------------------------------------------
# Research
# ---------------------------------------------------------------------------
def _related_counts(db: Session, iocs: dict[str, list[str]]) -> tuple[int, int]:
    event_count = 0
    alert_count = 0
    values = [item["value"] for item in flatten_iocs(iocs)][:6]
    for value in values:
        like = f"%{value}%"
        event_filters = [
            Event.message.ilike(like),
            Event.raw.ilike(like),
        ]
        alert_filters = [
            Alert.title.ilike(like),
            Alert.description.ilike(like),
            cast(Alert.evidence, String).ilike(like),
        ]
        if "." in value and ":" not in value and not value.lower().startswith("http"):
            event_filters.append(Event.source_ip == value)
            event_filters.append(Event.dest_ip == value)
        event_count += int(db.scalar(select(func.count()).select_from(Event).where(or_(*event_filters))) or 0)
        alert_count += int(db.scalar(select(func.count()).select_from(Alert).where(or_(*alert_filters))) or 0)
    return alert_count, event_count


def _risk_from_cves(cve_details: list[dict[str, Any]]) -> tuple[float, str]:
    scores = [item["cvss_score"] for item in cve_details if isinstance(item.get("cvss_score"), (int, float))]
    if not scores:
        return 0.0, ""
    max_score = float(max(scores))
    worst = max(cve_details, key=lambda item: item.get("cvss_score") or 0)
    return max_score, worst.get("severity") or ""


def _build_local_summary(
    query: str,
    matches: list[ThreatIndicator],
    cve_details: list[dict[str, Any]],
    observables: dict[str, list[str]],
    related_events: int,
    related_alerts: int,
) -> str:
    parts: list[str] = []
    observable_values = [item["value"] for item in flatten_iocs(observables)]
    if matches:
        top = max(matches, key=lambda item: item.confidence)
        parts.append(
            f"Local threat intelligence matched **{len(matches)}** indicator(s) for this query. "
            f"Highest-confidence match: `{top.value}` ({top.indicator_type}, {top.threat_type}, "
            f"{top.confidence}% confidence) — {top.description}"
        )
        if related_events or related_alerts:
            parts.append(
                f"The observable appears in **{related_events}** ingested event(s) and **{related_alerts}** alert(s) in this workspace."
            )
    elif observable_values:
        shown = [item["value"] for item in flatten_iocs(observables)][:5]
        parts.append(
            "No built-in threat-feed indicator matched "
            + ", ".join(f"`{value}`" for value in shown)
            + ". Absence of a local match does not guarantee safety; validate with external reputation sources or your SIEM before concluding."
        )
    cves_found = [item for item in cve_details if not item.get("error")]
    if cves_found:
        for item in cves_found:
            score_text = f" CVSS base score **{item['cvss_score']}** ({item.get('severity') or 'unrated'})." if item.get("cvss_score") is not None else ""
            parts.append(f"**{item['cve']}** — {item.get('description', 'No description available.')}{score_text}")
    cve_errors = [item for item in cve_details if item.get("error")]
    if cve_errors:
        parts.append(
            "Live NVD lookup was unavailable for "
            + ", ".join(item["cve"] for item in cve_errors)
            + "; the assessment relies on local knowledge only."
        )
    if not parts:
        parts.append(
            f"No indicators or CVEs were extracted from the query “{query}”. "
            "This is a knowledge-base lookup; provide an IP, domain, URL, file hash, CVE ID or describe the behaviour for a focused assessment."
        )
    return "\n\n".join(parts)


def research_threat_intel(
    db: Session,
    query: str,
    settings: Settings,
    *,
    use_llm: bool = True,
    llm: LLMClient | None = None,
) -> dict[str, Any]:
    """Research a query using local feed + optional NVD + optional LLM synthesis."""

    query = query.strip()
    observables = extract_iocs(query)
    indicator_map = load_indicator_map(db)
    matches: list[ThreatIndicator] = []
    seen_ids: set[str] = set()
    for item in flatten_iocs(observables):
        indicator = indicator_map.get(item["value"].lower())
        if indicator and indicator.id not in seen_ids:
            seen_ids.add(indicator.id)
            matches.append(indicator)

    cve_details: list[dict[str, Any]] = []
    if settings.nvd_enabled:
        for cve_id in observables.get("cve", [])[:2]:
            cve_details.append(fetch_nvd_cve(cve_id, settings))

    matched_threat_types = list(dict.fromkeys(indicator.threat_type for indicator in matches))
    matched_categories = list(
        dict.fromkeys(
            THREAT_TYPE_TO_CATEGORY[item] for item in matched_threat_types if item in THREAT_TYPE_TO_CATEGORY
        )
    )

    related_alerts, related_events = _related_counts(db, observables)

    # MITRE mapping: feed-derived first, then keyword hints from the query.
    techniques: list[dict[str, Any]] = []
    seen_techniques: set[str] = set()
    for technique in (
        techniques_for_threat_types(matched_threat_types)
        + techniques_for_categories(matched_categories)
        + techniques_for_keywords(query)
    ):
        technique_id = technique.get("technique_id")
        if technique_id and technique_id not in seen_techniques:
            seen_techniques.add(technique_id)
            techniques.append(technique)

    categories_for_recs = list(matched_categories)
    for technique in techniques:
        category = _TECHNIQUE_TO_CATEGORY.get(technique.get("technique_id", ""))
        if category and category not in categories_for_recs:
            categories_for_recs.append(category)
    recommendations = recommendations_for(categories_for_recs, matched_threat_types)

    # Verdict & risk score
    has_observables = bool(flatten_iocs(observables))
    if matches:
        max_confidence = max(indicator.confidence for indicator in matches)
        verdict = "malicious" if max_confidence >= 80 else "suspicious"
        risk_score = int(max_confidence)
    elif cve_details:
        max_cvss, _ = _risk_from_cves(cve_details)
        if max_cvss > 0:
            verdict = "suspicious" if max_cvss >= 7.0 else "informational"
            risk_score = int(round(max_cvss * 10))
        else:
            verdict, risk_score = "unknown", 0
    elif has_observables:
        verdict, risk_score = "unknown", 15
    else:
        verdict, risk_score = "informational", 10

    summary = _build_local_summary(
        query, matches, cve_details, observables, related_events, related_alerts
    )
    sources: list[str] = ["SentinelAI Built-in Threat Feed (synthetic)"]
    if settings.nvd_enabled and observables.get("cve"):
        sources.append("NVD API 2.0 (NIST)")
    sources.append("MITRE ATT&CK knowledge base")

    resolved_llm = llm or LLMClient(settings)
    llm_used = False
    if use_llm and resolved_llm.enabled:
        context_lines = [
            f"Query: {query}",
            f"Observables: {json.dumps(flatten_iocs(observables)[:10])}",
            f"Local feed matches: {json.dumps([{ 'value': m.value, 'type': m.indicator_type, 'threat_type': m.threat_type, 'confidence': m.confidence, 'description': m.description } for m in matches])}",
            f"CVE details: {json.dumps(cve_details)[:2500]}",
            f"Related workspace events: {related_events}; alerts: {related_alerts}",
            f"Deterministic assessment: {summary}",
        ]
        llm_text = resolved_llm.generate(
            system_prompt=(
                "You are SentinelAI's threat intelligence analyst. Write a concise, factual "
                "assessment for a SOC analyst in Markdown (120-180 words). Use only the provided "
                "evidence, state uncertainty explicitly, and never invent indicator verdicts. "
                "End with the defensive priorities in order."
            ),
            user_prompt="\n".join(context_lines),
            max_tokens=420,
        )
        if llm_text:
            summary = f"{summary}\n\n### AI Analyst Assessment\n{llm_text}"
            llm_used = True
            sources.insert(0, "LLM synthesis (OpenAI-compatible provider)")
        else:
            sources.append("LLM synthesis unavailable — deterministic analysis shown")

    researched_at = utcnow()
    result: dict[str, Any] = {
        "query": query,
        "verdict": verdict,
        "risk_score": max(0, min(100, int(risk_score))),
        "summary": summary,
        "observables": observables,
        "local_matches": matches,
        "cve_details": cve_details,
        "mitre_techniques": techniques,
        "recommendations": recommendations,
        "related_alerts": related_alerts,
        "related_events": related_events,
        "sources": sources,
        "llm_used": llm_used,
        "researched_at": researched_at,
    }

    record = ResearchRecord(
        query=query[:500],
        verdict=verdict,
        risk_score=int(result["risk_score"]),
        result={
            key: (
                [item.value for item in value]
                if key == "local_matches"
                else (
                    value.isoformat()
                    if key == "researched_at"
                    else value
                )
            )
            for key, value in result.items()
        },
    )
    db.add(record)
    db.commit()
    return result
