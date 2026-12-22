"""Alert correlation: alerts -> entity graph -> multi-stage incidents.

Alerts are clustered when they share a graph-linkable entity (external or
internal IP, account, host or domain) and fall inside the correlation window
(default 24 hours). A cluster becomes an incident when it contains at least two
distinct attack categories or any critical alert. Existing incidents touched
by a cluster are merged, so incidents evolve as new telemetry arrives.
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

import networkx as nx
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.constants import CATEGORY_META, SEVERITY_ORDER, SEVERITY_SCORE
from app.core.text import extract_iocs, is_external_ip, is_internal_ip, is_ip
from app.core.utils import to_iso, utcnow
from app.models import Alert, Incident, Investigation, Report, ThreatIndicator
from app.services.threat_intel import load_indicator_map

_ENTITY_FIELDS = (
    ("ip", "ips"),
    ("user", "users"),
    ("host", "hosts"),
    ("domain", "domains"),
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _normalize(value: Any) -> str:
    return str(value).strip().lower()


def _alert_entity_keys(alert: Alert) -> set[tuple[str, str]]:
    entities = alert.entities or {}
    keys: set[tuple[str, str]] = set()
    for kind, field in _ENTITY_FIELDS:
        for value in entities.get(field) or []:
            if value:
                keys.add((kind, _normalize(value)))
    return keys


def alert_time(alert: Alert) -> datetime:
    """Event time for correlation (falls back to creation time)."""

    timestamp = (alert.evidence or {}).get("timestamp")
    if isinstance(timestamp, str):
        try:
            parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            if parsed.tzinfo is not None:
                parsed = parsed.astimezone(UTC).replace(tzinfo=None)
            return parsed
        except ValueError:
            pass
    return alert.created_at


def _alert_sort_key(alert: Alert) -> tuple[datetime, datetime, str]:
    return (alert_time(alert), alert.created_at, alert.id or "")


def _severity_max(severities: list[str], default: str = "low") -> str:
    return max(severities, key=lambda value: SEVERITY_ORDER.get(value, 0), default=default)


def _meta(category: str) -> dict[str, Any]:
    return CATEGORY_META.get(
        category,
        {
            "label": category.replace("_", " ").title(),
            "short": category.replace("_", " ").title(),
            "tactic": "",
            "technique_id": "",
            "technique_name": "",
            "base_severity": "medium",
            "stage_order": 99,
        },
    )


# ---------------------------------------------------------------------------
# Graph used by the UI and the agent
# ---------------------------------------------------------------------------
def build_incident_graph(alerts: list[Alert]) -> dict[str, Any]:
    """Build an entity/alert graph for visualisation and analysis."""

    graph = nx.Graph()
    for alert in alerts:
        alert_node = f"alert:{alert.id}"
        meta = _meta(alert.category)
        graph.add_node(
            alert_node,
            id=alert_node,
            type="alert",
            label=meta.get("short", alert.category),
            detail=alert.title,
            severity=alert.severity,
            category=alert.category,
            confidence=alert.confidence,
            source=alert.source,
        )
        entities = alert.entities or {}
        evidence = alert.evidence or {}
        for kind, field in _ENTITY_FIELDS:
            for raw_value in entities.get(field) or []:
                if not raw_value:
                    continue
                value = str(raw_value)
                node_id = f"{kind}:{_normalize(value)}"
                if node_id not in graph:
                    if kind == "ip":
                        subtype = "external" if is_external_ip(value) else "internal" if is_internal_ip(value) else "ip"
                    else:
                        subtype = kind
                    graph.add_node(node_id, id=node_id, type=kind, subtype=subtype, label=value)
                if kind == "ip":
                    source_ip = _normalize(evidence.get("source_ip") or "")
                    dest_ip = _normalize(evidence.get("dest_ip") or "")
                    normalized = _normalize(value)
                    if normalized == source_ip and normalized == dest_ip:
                        relation = "involved"
                    elif normalized == source_ip:
                        relation = "source"
                    elif normalized == dest_ip:
                        relation = "target"
                    else:
                        relation = "ip"
                elif kind == "user":
                    relation = "account"
                elif kind == "host":
                    relation = "host"
                else:
                    relation = "domain"
                graph.add_edge(alert_node, node_id, relation=relation)

    nodes = [dict(data) for _, data in graph.nodes(data=True)]
    edges = [
        {"source": source, "target": target, "relation": data.get("relation", "")}
        for source, target, data in graph.edges(data=True)
    ]
    return {"nodes": nodes, "edges": edges}


def graph_stats(graph: dict[str, Any]) -> dict[str, Any]:
    nodes = graph.get("nodes", [])
    edges = graph.get("edges", [])
    by_type: dict[str, int] = defaultdict(int)
    for node in nodes:
        by_type[node.get("type", "unknown")] += 1
    return {"nodes": len(nodes), "edges": len(edges), "by_type": dict(by_type)}


# ---------------------------------------------------------------------------
# Incident field derivation
# ---------------------------------------------------------------------------
def _attack_chain(alerts: list[Alert]) -> list[dict[str, Any]]:
    grouped: dict[str, list[Alert]] = defaultdict(list)
    for alert in alerts:
        grouped[alert.category].append(alert)
    stages: list[dict[str, Any]] = []
    for category, items in grouped.items():
        items = sorted(items, key=_alert_sort_key)
        meta = _meta(category)
        technique_ids = [item.technique_id for item in items if item.technique_id]
        technique_names = [item.technique_name for item in items if item.technique_name]
        stages.append(
            {
                "order": 0,
                "category": category,
                "label": meta.get("label", category),
                "short": meta.get("short", category),
                "tactic": items[0].tactic or meta.get("tactic", ""),
                "technique_id": technique_ids[0] if technique_ids else (meta.get("technique_id") or None),
                "technique_name": (
                    technique_names[0] if technique_names else (meta.get("technique_name") or None)
                ),
                "first_seen": to_iso(alert_time(items[0])),
                "last_seen": to_iso(alert_time(items[-1])),
                "alert_count": len(items),
                "severity": _severity_max([item.severity for item in items]),
                "confidence": round(sum(item.confidence for item in items) / len(items), 2),
                "alert_ids": [item.id for item in items],
                "sample_title": items[0].title,
            }
        )
    stages.sort(
        key=lambda stage: (
            int(_meta(stage["category"]).get("stage_order", 99)),
            stage["first_seen"] or "",
        )
    )
    for idx, stage in enumerate(stages, start=1):
        stage["order"] = idx
    return stages


def _mitre_techniques(alerts: list[Alert]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    techniques: list[dict[str, Any]] = []
    for alert in sorted(alerts, key=_alert_sort_key):
        technique_id = alert.technique_id
        if not technique_id or technique_id in seen:
            continue
        seen.add(technique_id)
        techniques.append(
            {
                "technique_id": technique_id,
                "technique_name": alert.technique_name or "",
                "tactic": alert.tactic or "",
                "category": alert.category,
            }
        )
    return techniques


def _iocs_from_alerts(
    alerts: list[Alert], indicator_map: dict[str, ThreatIndicator]
) -> list[dict[str, Any]]:
    collected: dict[tuple[str, str], dict[str, Any]] = {}

    def add(ioc_type: str, value: str) -> None:
        key = (ioc_type, value.lower())
        if key in collected:
            return
        indicator = indicator_map.get(value.lower())
        collected[key] = {
            "type": ioc_type,
            "value": value,
            "malicious": bool(indicator),
            "threat_type": indicator.threat_type if indicator else None,
            "source": indicator.source if indicator else "Observed in telemetry",
            "confidence": indicator.confidence if indicator else None,
        }

    for alert in sorted(alerts, key=_alert_sort_key):
        evidence = alert.evidence or {}
        for ip_key in ("source_ip", "dest_ip"):
            value = evidence.get(ip_key)
            if value and is_ip(value) and is_external_ip(value):
                add("ip", value)
        message = str(evidence.get("message") or "")
        extracted = extract_iocs(message)
        for domain in extracted["domain"]:
            add("domain", domain)
        for url in extracted["url"]:
            add("url", url)
        for key in ("sha256", "sha1", "md5"):
            for value in extracted[key]:
                add(key, value)
        matched = (alert.explanation or {}).get("matched_indicator")
        if isinstance(matched, dict) and matched.get("value"):
            add(str(matched.get("indicator_type", "ip")), str(matched["value"]))
    return list(collected.values())


def _affected_assets(alerts: list[Alert]) -> dict[str, list[str]]:
    hosts: set[str] = set()
    users: set[str] = set()
    internal_ips: set[str] = set()
    for alert in alerts:
        entities = alert.entities or {}
        hosts.update(str(value) for value in entities.get("hosts") or [] if value)
        users.update(str(value) for value in entities.get("users") or [] if value)
        for value in entities.get("ips") or []:
            if value and is_ip(str(value)) and not is_external_ip(str(value)):
                internal_ips.add(str(value))
    return {
        "hosts": sorted(hosts),
        "users": sorted(users),
        "internal_ips": sorted(internal_ips),
    }


def _build_summary(
    stages: list[dict[str, Any]],
    alerts: list[Alert],
    assets: dict[str, list[str]],
    techniques: list[dict[str, Any]],
) -> str:
    chain = " → ".join(stage["label"] for stage in stages)
    first = alert_time(alerts[0])
    last = alert_time(alerts[-1])
    hosts = assets.get("hosts") or []
    users = assets.get("users") or []
    external_ips: list[str] = []
    for alert in alerts:
        value = (alert.evidence or {}).get("source_ip")
        if value and is_external_ip(value) and value not in external_ips:
            external_ips.append(value)
    technique_ids = ", ".join(item["technique_id"] for item in techniques[:6])
    sentences = [
        f"Between {first:%Y-%m-%d %H:%M} and {last:%Y-%m-%d %H:%M} UTC, SentinelAI correlated "
        f"{len(alerts)} detection(s) into a {len(stages)}-stage sequence: {chain}."
    ]
    scope_bits: list[str] = []
    if hosts:
        scope_bits.append(f"{len(hosts)} host(s) ({', '.join(hosts[:4])}{'…' if len(hosts) > 4 else ''})")
    if users:
        scope_bits.append(f"{len(users)} account(s) ({', '.join(users[:4])}{'…' if len(users) > 4 else ''})")
    if external_ips:
        scope_bits.append(f"external source(s) {', '.join(external_ips[:3])}")
    if scope_bits:
        sentences.append("Observed scope: " + "; ".join(scope_bits) + ".")
    if technique_ids:
        sentences.append(f"Activity maps to MITRE ATT&CK technique(s) {technique_ids}.")
    categories = {stage["category"] for stage in stages}
    if "data_exfiltration" in categories:
        sentences.append(
            "Evidence indicates data left the environment; treat affected accounts and data as "
            "compromised and prioritise containment."
        )
    elif "privilege_escalation" in categories:
        sentences.append(
            "An actor appears to have obtained elevated access; isolate affected hosts and review "
            "persistence mechanisms."
        )
    elif "malware_beacon" in categories:
        sentences.append(
            "Periodic outbound connections indicate an established command-and-control channel; "
            "isolate the host and block the destination."
        )
    elif "lateral_movement" in categories:
        sentences.append(
            "Credential reuse across hosts indicates lateral movement; disable the account and "
            "segment east-west traffic."
        )
    else:
        sentences.append("Review the linked evidence, validate scope and apply the recommended defensive actions.")
    return " ".join(sentences)


def _title_for(stages: list[dict[str, Any]], severity: str) -> str:
    chain = " → ".join(stage.get("short") or stage["label"] for stage in stages)
    if not chain:
        return "Security incident"
    if len(stages) >= 2:
        return f"Multi-stage attack: {chain}"
    return f"{severity.title()} incident: {chain}"


def _apply_incident_fields(db: Session, incident: Incident, alerts: list[Alert]) -> None:
    """Recompute all derived incident fields from its alerts."""

    alerts = sorted(alerts, key=_alert_sort_key)
    stages = _attack_chain(alerts)
    techniques = _mitre_techniques(alerts)
    indicator_map = load_indicator_map(db)
    severity = _severity_max([alert.severity for alert in alerts], default="low")
    confidences = sorted((alert.confidence for alert in alerts), reverse=True)
    top = confidences[:3]
    confidence = round(max(confidences) * 0.6 + (sum(top) / len(top)) * 0.4, 2) if confidences else 0.0
    assets = _affected_assets(alerts)
    incident.title = _title_for(stages, severity)
    incident.severity = severity
    incident.confidence = confidence
    incident.attack_chain = stages
    incident.mitre_techniques = techniques
    incident.iocs = _iocs_from_alerts(alerts, indicator_map)
    incident.affected_assets = assets
    incident.summary = _build_summary(stages, alerts, assets, techniques)
    if alerts:
        incident.first_seen = alert_time(alerts[0])
        incident.last_seen = alert_time(alerts[-1])
        incident.created_at = min(incident.created_at or utcnow(), incident.first_seen)
    incident.updated_at = utcnow()


def _fingerprint(incident: Incident) -> str:
    payload = {
        "title": incident.title,
        "summary": incident.summary,
        "severity": incident.severity,
        "confidence": incident.confidence,
        "attack_chain": incident.attack_chain,
        "mitre": incident.mitre_techniques,
        "iocs": incident.iocs,
        "assets": incident.affected_assets,
        "first_seen": to_iso(incident.first_seen),
        "last_seen": to_iso(incident.last_seen),
    }
    return json.dumps(payload, sort_keys=True, default=str)


# ---------------------------------------------------------------------------
# Correlation entrypoint
# ---------------------------------------------------------------------------
def correlate_alerts(db: Session, settings: Settings) -> dict[str, int]:
    """Cluster eligible alerts and create/update/merge incidents."""

    window = timedelta(minutes=settings.correlation_window_minutes)
    alerts = list(
        db.scalars(
            select(Alert).where(Alert.status != "false_positive").order_by(Alert.created_at, Alert.id)
        ).all()
    )
    if not alerts:
        return {"incidents_created": 0, "incidents_updated": 0}

    alert_map = {alert.id: alert for alert in alerts}
    entity_groups: dict[tuple[str, str], list[Alert]] = defaultdict(list)
    for alert in alerts:
        for key in _alert_entity_keys(alert):
            entity_groups[key].append(alert)

    graph = nx.Graph()
    for alert in alerts:
        graph.add_node(alert.id)
    for group in entity_groups.values():
        if len(group) < 2:
            continue
        ordered = sorted(group, key=_alert_sort_key)
        for i, first in enumerate(ordered):
            for second in ordered[i + 1 :]:
                if alert_time(second) - alert_time(first) > window:
                    break
                graph.add_edge(first.id, second.id)

    incidents_created = 0
    incidents_updated = 0

    for component in nx.connected_components(graph):
        cluster = sorted((alert_map[alert_id] for alert_id in component), key=_alert_sort_key)
        categories = {alert.category for alert in cluster}
        critical = any(alert.severity == "critical" for alert in cluster)
        qualifies = (len(cluster) >= 2 and len(categories) >= 2) or critical
        if not qualifies:
            continue

        linked_ids = {alert.incident_id for alert in cluster if alert.incident_id}
        existing: list[Incident] = []
        if linked_ids:
            existing = list(
                db.scalars(
                    select(Incident)
                    .where(Incident.id.in_(linked_ids))
                    .order_by(Incident.created_at, Incident.id)
                ).all()
            )

        if existing:
            primary = existing[0]
            others = existing[1:]
            changed = bool(others)
            for other in others:
                # Move every child row (including alerts outside this cluster) to the surviving incident.
                db.execute(update(Alert).where(Alert.incident_id == other.id).values(incident_id=primary.id))
                db.execute(update(Report).where(Report.incident_id == other.id).values(incident_id=primary.id))
                db.execute(
                    update(Investigation).where(Investigation.incident_id == other.id).values(incident_id=primary.id)
                )
                db.execute(delete(Incident).where(Incident.id == other.id))
            if others:
                db.flush()
                db.expire_all()
            primary = db.get(Incident, primary.id)
            if primary is None:  # pragma: no cover - defensive
                continue
            for alert in cluster:
                fresh = db.get(Alert, alert.id)
                if fresh is not None and fresh.incident_id != primary.id:
                    fresh.incident_id = primary.id
                    changed = True
            db.commit()
            db.expire_all()
            primary = db.get(Incident, primary.id)
            if primary is None:  # pragma: no cover - defensive
                continue
            all_alerts = list(
                db.scalars(
                    select(Alert).where(Alert.incident_id == primary.id).order_by(Alert.created_at, Alert.id)
                ).all()
            )
            before = _fingerprint(primary)
            if primary.status == "resolved" and changed:
                primary.status = "open"
            _apply_incident_fields(db, primary, all_alerts)
            after = _fingerprint(primary)
            db.add(primary)
            db.commit()
            if changed or before != after:
                incidents_updated += 1
        else:
            incident = Incident(title="Pending correlation", summary="")
            db.add(incident)
            db.flush()
            for alert in cluster:
                fresh = db.get(Alert, alert.id)
                if fresh is not None:
                    fresh.incident_id = incident.id
            db.commit()
            db.expire_all()
            fresh_incident = db.get(Incident, incident.id)
            if fresh_incident is None:  # pragma: no cover - defensive
                continue
            all_alerts = list(
                db.scalars(
                    select(Alert)
                    .where(Alert.incident_id == fresh_incident.id)
                    .order_by(Alert.created_at, Alert.id)
                ).all()
            )
            fresh_incident.created_at = utcnow()
            _apply_incident_fields(db, fresh_incident, all_alerts)
            db.add(fresh_incident)
            db.commit()
            incidents_created += 1

    return {"incidents_created": incidents_created, "incidents_updated": incidents_updated}


def recompute_incident(db: Session, incident_id: str | None) -> Incident | None:
    """Recompute an incident from its non-false-positive alerts, deleting it when none remain."""

    if not incident_id:
        return None
    db.expire_all()
    incident = db.get(Incident, incident_id)
    if incident is None:
        return None
    alerts = list(
        db.scalars(
            select(Alert)
            .where(Alert.incident_id == incident.id, Alert.status != "false_positive")
            .order_by(Alert.created_at, Alert.id)
        ).all()
    )
    if not alerts:
        db.delete(incident)
        db.commit()
        return None
    _apply_incident_fields(db, incident, alerts)
    db.add(incident)
    db.commit()
    return incident


# ---------------------------------------------------------------------------
# Serialisation helpers
# ---------------------------------------------------------------------------
def incident_categories(incident: Incident) -> list[str]:
    return [stage["category"] for stage in (incident.attack_chain or []) if stage.get("category")]


def incident_alert_count(incident: Incident) -> int:
    stages = incident.attack_chain or []
    if stages:
        return sum(int(stage.get("alert_count", 0)) for stage in stages)
    return len(incident.alerts or [])


def risk_summary(incident: Incident) -> dict[str, Any]:
    return {
        "severity": incident.severity,
        "severity_score": SEVERITY_SCORE.get(incident.severity, 0.5),
        "confidence": incident.confidence,
    }
