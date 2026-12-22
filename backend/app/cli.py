"""SentinelAI command-line interface (``sentinelai`` console script)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.config import Settings, get_settings


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, default=str))


def _open_session(settings: Settings) -> Session:
    from app.database import Base, build_engine, build_session_factory, ensure_sqlite_directory

    ensure_sqlite_directory(settings.database_url)
    engine = build_engine(settings.database_url)
    Base.metadata.create_all(bind=engine)
    return build_session_factory(engine)()


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------
def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run("app.main:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def cmd_seed(args: argparse.Namespace) -> int:
    from app.services.demo import is_seeded, reset_workspace, seed_demo
    from app.services.ml.engine import get_detection_engine
    from app.services.threat_intel import seed_threat_feed

    settings = get_settings()
    with _open_session(settings) as db:
        feed = seed_threat_feed(db)
        if args.reset:
            reset_workspace(db)
        elif is_seeded(db):
            print("Workspace already contains events. Use `sentinelai seed --reset` to rebuild it.")
            return 0
        result = seed_demo(
            db,
            settings,
            engine=get_detection_engine(),
            force=args.reset,
            auto_investigate=settings.auto_investigate,
        )
        _print_json({"feed": feed, "demo": result})
    return 0


def cmd_investigate(args: argparse.Namespace) -> int:
    from app.services.agent import run_investigation, top_incident
    from app.services.reports import generate_report

    settings = get_settings()
    with _open_session(settings) as db:
        if args.incident_id:
            from app.models import Incident

            incident = db.get(Incident, args.incident_id)
            if incident is None:
                print(f"Incident not found: {args.incident_id}", file=sys.stderr)
                return 1
        else:
            incident = top_incident(db)
            if incident is None:
                print("No incidents found. Run `sentinelai seed` first.", file=sys.stderr)
                return 1
        investigation = run_investigation(
            db, settings, incident, query=args.query, use_llm=not args.no_llm
        )
        output: dict[str, Any] = {
            "incident_id": incident.id,
            "investigation_id": investigation.id,
            "llm_used": investigation.llm_used,
            "duration_ms": investigation.duration_ms,
            "tools": [step.get("tool") for step in investigation.steps],
            "conclusion": investigation.conclusion,
            "recommendations": investigation.recommendations,
        }
        if args.with_report:
            report = generate_report(db, settings, incident, use_llm=not args.no_llm, investigation=investigation)
            output["report_id"] = report.id
        _print_json(output)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    from app.models import Incident
    from app.services.reports import generate_report

    settings = get_settings()
    with _open_session(settings) as db:
        incident = db.get(Incident, args.incident_id)
        if incident is None:
            print(f"Incident not found: {args.incident_id}", file=sys.stderr)
            return 1
        report = generate_report(db, settings, incident, use_llm=not args.no_llm)
        if args.output:
            path = Path(args.output)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(report.content, encoding="utf-8")
            print(f"Report {report.id} written to {path}")
        else:
            print(report.content)
    return 0


def cmd_research(args: argparse.Namespace) -> int:
    from app.services.threat_intel import research_threat_intel, seed_threat_feed

    settings = get_settings()
    query = " ".join(args.query)
    with _open_session(settings) as db:
        seed_threat_feed(db)
        result = research_threat_intel(db, query, settings, use_llm=not args.no_llm)
        _print_json(
            {
                "query": result["query"],
                "verdict": result["verdict"],
                "risk_score": result["risk_score"],
                "summary": result["summary"],
                "observables": result["observables"],
                "mitre_techniques": result["mitre_techniques"],
                "recommendations": result["recommendations"],
                "sources": result["sources"],
                "llm_used": result["llm_used"],
            }
        )
    return 0


def cmd_model_info(_args: argparse.Namespace) -> int:
    from app.services.ml.engine import get_detection_engine

    info = get_detection_engine().model_info()
    _print_json(
        {
            "classifier": info["classifier"],
            "anomaly_detector": info["anomaly_detector"],
            "training_samples": info["training_samples"],
            "test_samples": info["test_samples"],
            "metrics": {
                "accuracy": info["metrics"]["accuracy"],
                "precision_macro": info["metrics"]["precision_macro"],
                "recall_macro": info["metrics"]["recall_macro"],
                "f1_macro": info["metrics"]["f1_macro"],
            },
            "top_features": [
                {"feature": item["feature"], "importance": item["importance"]}
                for item in info["feature_importances"][:6]
            ],
            "library_versions": info["library_versions"],
        }
    )
    return 0


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinelai",
        description="SentinelAI — Autonomous Cybersecurity Intelligence System CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="Run the FastAPI server (seeds the demo workspace on first start)")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--reload", action="store_true", help="Enable auto-reload for development")
    serve.set_defaults(func=cmd_serve)

    seed = sub.add_parser("seed", help="Seed the threat feed and demo scenarios")
    seed.add_argument("--reset", action="store_true", help="Clear existing workspace data first")
    seed.set_defaults(func=cmd_seed)

    investigate = sub.add_parser("investigate", help="Run the autonomous SOC agent on an incident")
    investigate.add_argument("incident_id", nargs="?", help="Incident id (defaults to the top incident)")
    investigate.add_argument("--query", default=None, help="Optional analyst focus for the investigation")
    investigate.add_argument("--no-llm", action="store_true", help="Skip the optional LLM synthesis")
    investigate.add_argument("--with-report", action="store_true", help="Also generate a Markdown report")
    investigate.set_defaults(func=cmd_investigate)

    report = sub.add_parser("report", help="Generate an incident report")
    report.add_argument("incident_id")
    report.add_argument("--no-llm", action="store_true", help="Skip the optional LLM executive brief")
    report.add_argument("--output", "-o", default=None, help="Write the Markdown report to this file")
    report.set_defaults(func=cmd_report)

    research = sub.add_parser("research", help="Research an IP, domain, URL, hash, CVE or behaviour")
    research.add_argument("query", nargs="+")
    research.add_argument("--no-llm", action="store_true", help="Skip the optional LLM synthesis")
    research.set_defaults(func=cmd_research)

    model_info = sub.add_parser("model-info", help="Train the models and print their evaluation metrics")
    model_info.set_defaults(func=cmd_model_info)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
