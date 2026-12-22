"""Train/evaluate the SentinelAI detection models and print a model card.

The RandomForest attack classifier and the benign-only IsolationForest anomaly
detector are trained deterministically in-process from the synthetic dataset
(seed=42). This helper simply runs that training and prints the evaluation so
reviewers can inspect accuracy, macro-F1, per-class scores, feature importances
and the confusion matrix without starting the API.

Usage:
    python scripts/train_models.py
    python scripts/train_models.py --json
"""

from __future__ import annotations

import argparse
import json

from app.services.ml.engine import DetectionEngine


def _print_card(info: dict) -> None:
    metrics = info["metrics"]
    print(f"SentinelAI detection models | trained_at={info['trained_at']}")
    print(f"  classifier       : {info['classifier']} ({info['training_samples']} train / {info['test_samples']} test rows)")
    print(f"  anomaly detector : {info['anomaly_detector']} ({info['anomaly']['trained_on']})")
    print(
        "  hold-out metrics : "
        f"accuracy={metrics['accuracy']:.4f}  macro-P={metrics['precision_macro']:.4f}  "
        f"macro-R={metrics['recall_macro']:.4f}  macro-F1={metrics['f1_macro']:.4f}"
    )
    print("  per class:")
    for row in metrics["per_class"]:
        print(
            f"    {row['label']:<22} precision={row['precision']:.3f} "
            f"recall={row['recall']:.3f} f1={row['f1']:.3f} support={row['support']}"
        )
    print("  top feature importances:")
    for item in info["feature_importances"][:8]:
        print(f"    {item['feature']:<26} {item['importance']:.4f}  ({item['label']})")
    print("  confusion matrix (rows=true, cols=pred):")
    labels = info["confusion_matrix"]["labels"]
    matrix = info["confusion_matrix"]["matrix"]
    width = max(len(label) for label in labels)
    print(" " * (width + 2) + " ".join(f"{label[:6]:>6}" for label in labels))
    for label, row in zip(labels, matrix, strict=True):
        print(f"{label:<{width}}  " + " ".join(f"{value:>6}" for value in row))
    print(f"  training policy  : {info['training_policy']}")
    versions = info["library_versions"]
    print(f"  libraries        : scikit-learn {versions['scikit-learn']}, numpy {versions['numpy']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Train/evaluate SentinelAI models and print a model card.")
    parser.add_argument("--json", action="store_true", help="emit the raw JSON model card instead of a table")
    args = parser.parse_args(argv)

    info = DetectionEngine().model_info()
    if args.json:
        print(json.dumps(info, indent=2))
    else:
        _print_card(info)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
