"""Hybrid ML detection engine: supervised attack classifier + anomaly detector.

* ``RandomForestClassifier`` classifies events into attack categories using the
  engineered feature vector.
* ``IsolationForest`` (trained only on benign samples) provides an unsupervised
  anomaly score that can surface activity that does not match known classes.
* Explainability is built in: global feature importances plus per-event local
  explanations using occlusion deltas against a benign baseline.

Both models are trained deterministically at process start (~1 s) so the demo
needs no pre-trained binary artefacts. The design keeps training data and
inference in one process for reproducibility; a production deployment can swap
in a persisted model without changing the API.
"""

from __future__ import annotations

from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

from app.core.constants import (
    CATEGORY_META,
    FEATURE_DESCRIPTIONS,
    FEATURE_LABELS,
    FEATURE_NAMES,
)
from app.services.ml.synthetic import generate_training_data


class DetectionEngine:
    """Trains and serves the classifier + anomaly detector."""

    def __init__(self, samples_per_class: int = 320, seed: int = 42) -> None:
        self.seed = seed
        self.samples_per_class = samples_per_class

        X, y = generate_training_data(samples_per_class=samples_per_class, seed=seed)
        labels_array = np.asarray(y)
        X_train, X_test, y_train, y_test = train_test_split(
            X, labels_array, test_size=0.25, random_state=seed, stratify=labels_array
        )

        self.classifier = RandomForestClassifier(
            n_estimators=200,
            max_depth=12,
            min_samples_leaf=2,
            random_state=seed,
            n_jobs=-1,
            class_weight="balanced",
        )
        self.classifier.fit(X_train, y_train)
        self.classes_: list[str] = [str(label) for label in self.classifier.classes_]

        y_pred = self.classifier.predict(X_test)
        report = classification_report(y_test, y_pred, output_dict=True, zero_division=0)
        self.metrics_: dict[str, Any] = {
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision_macro": round(float(precision_score(y_test, y_pred, average="macro", zero_division=0)), 4),
            "recall_macro": round(float(recall_score(y_test, y_pred, average="macro", zero_division=0)), 4),
            "f1_macro": round(float(f1_score(y_test, y_pred, average="macro", zero_division=0)), 4),
            "per_class": [
                {
                    "label": label,
                    "precision": round(float(report[label]["precision"]), 4),
                    "recall": round(float(report[label]["recall"]), 4),
                    "f1": round(float(report[label]["f1-score"]), 4),
                    "support": int(report[label]["support"]),
                }
                for label in self.classes_
            ],
        }
        matrix = confusion_matrix(y_test, y_pred, labels=self.classes_)
        self.confusion_matrix_: dict[str, Any] = {
            "labels": self.classes_,
            "matrix": [[int(cell) for cell in row] for row in matrix],
        }

        # --- Anomaly detector trained on benign rows only --------------------
        benign_mask = y_train == "benign"
        benign_train = X_train[benign_mask]
        self.anomaly = IsolationForest(
            n_estimators=200,
            contamination=0.06,
            random_state=seed,
            n_jobs=-1,
        )
        self.anomaly.fit(benign_train)
        raw_benign = -self.anomaly.decision_function(benign_train)
        self.anomaly_raw_threshold = float(max(np.quantile(raw_benign, 0.95), 0.0))
        self.anomaly_scale = float(max(np.std(raw_benign), 0.02))

        # --- Explanations baseline (median benign profile) -------------------
        self.baseline = np.median(benign_train, axis=0)
        self.benign_mean = benign_train.mean(axis=0)
        self.benign_std = benign_train.std(axis=0) + 1e-6
        self.feature_importances_ = {
            name: round(float(value), 5)
            for name, value in zip(FEATURE_NAMES, self.classifier.feature_importances_, strict=False)
        }
        self.trained_at = datetime.now(UTC).isoformat()
        self.training_samples = int(len(X))
        self.test_samples = int(len(X_test))

    # ------------------------------------------------------------------
    # Inference
    # ------------------------------------------------------------------
    def _matrix(self, features_list: list[dict[str, float]]) -> np.ndarray:
        return np.asarray(
            [[float(item.get(name, 0.0)) for name in FEATURE_NAMES] for item in features_list],
            dtype=float,
        )

    def _anomaly(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        raw = -self.anomaly.decision_function(X)
        scores = 1.0 / (1.0 + np.exp(-(raw - self.anomaly_raw_threshold) / self.anomaly_scale))
        return raw, scores

    def _explain_one(
        self,
        x: np.ndarray,
        predicted: str,
        confidence: float,
        probabilities: np.ndarray,
        anomaly_score: float,
    ) -> dict[str, Any]:
        n_features = len(FEATURE_NAMES)
        zscores = (x - self.benign_mean) / self.benign_std

        if predicted != "benign":
            predicted_index = self.classes_.index(predicted)
            occluded = np.tile(x, (n_features, 1))
            occluded[np.arange(n_features), np.arange(n_features)] = self.baseline
            occluded_probs = self.classifier.predict_proba(occluded)[:, predicted_index]
            deltas = probabilities[predicted_index] - occluded_probs
            ranking = sorted(range(n_features), key=lambda j: abs(float(deltas[j])), reverse=True)
            top_features = [
                {
                    "feature": FEATURE_NAMES[j],
                    "label": FEATURE_LABELS[FEATURE_NAMES[j]],
                    "value": round(float(x[j]), 4),
                    "baseline": round(float(self.baseline[j]), 4),
                    "impact": round(float(deltas[j]), 4),
                    "z_score": round(float(zscores[j]), 2),
                    "direction": "increases risk" if deltas[j] >= 0 else "decreases risk",
                }
                for j in ranking
                if abs(float(deltas[j])) > 0.0005
            ][:5]
            contributors = ", ".join(
                f"{item['label'].lower()} ({item['value']:g} vs baseline {item['baseline']:g})"
                for item in top_features[:3]
            )
            label = CATEGORY_META.get(predicted, {}).get("label", predicted.replace("_", " ").title())
            summary = (
                f"Classifier predicts {label} with {confidence:.0%} confidence. "
                f"Strongest contributors: {contributors or 'multivariate feature pattern'}. "
                f"Anomaly score {anomaly_score:.2f}."
            )
            return {
                "method": "occlusion",
                "impact_kind": "probability_delta",
                "predicted_label": predicted,
                "confidence": round(confidence, 4),
                "anomaly_score": round(float(anomaly_score), 4),
                "baseline": "median benign training profile",
                "top_features": top_features,
                "summary": summary,
            }

        ranking = sorted(range(n_features), key=lambda j: abs(float(zscores[j])), reverse=True)
        top_features = [
            {
                "feature": FEATURE_NAMES[j],
                "label": FEATURE_LABELS[FEATURE_NAMES[j]],
                "value": round(float(x[j]), 4),
                "baseline": round(float(self.benign_mean[j]), 4),
                "impact": round(float(zscores[j]), 2),
                "z_score": round(float(zscores[j]), 2),
                "direction": "above baseline" if zscores[j] >= 0 else "below baseline",
            }
            for j in ranking
            if abs(float(zscores[j])) > 0.25
        ][:5]
        deviations = ", ".join(f"{item['label'].lower()} (z={item['z_score']:+.1f})" for item in top_features[:3])
        summary = (
            f"Classified as benign with {confidence:.0%} confidence; no known attack pattern matched. "
            f"{('Largest deviations from the benign baseline: ' + deviations + '. ') if deviations else 'Feature profile matches the benign baseline. '}"
            f"Anomaly score {anomaly_score:.2f}."
        )
        return {
            "method": "z_score_deviation",
            "impact_kind": "z_score",
            "predicted_label": "benign",
            "confidence": round(confidence, 4),
            "anomaly_score": round(float(anomaly_score), 4),
            "baseline": "benign training mean / std",
            "top_features": top_features,
            "summary": summary,
        }

    def analyze(self, features_list: list[dict[str, float]]) -> list[dict[str, Any]]:
        """Classify and score a batch of feature dictionaries.

        Each result contains: ``anomaly_score``, ``is_anomaly``,
        ``predicted_label``, ``classifier_confidence``, ``probabilities`` and
        ``explanation``.
        """

        if not features_list:
            return []
        X = self._matrix(features_list)
        raw, anomaly_scores = self._anomaly(X)
        proba_matrix = self.classifier.predict_proba(X)
        predicted_indices = np.argmax(proba_matrix, axis=1)
        results: list[dict[str, Any]] = []
        for row_index in range(len(features_list)):
            predicted = self.classes_[int(predicted_indices[row_index])]
            probabilities = proba_matrix[row_index]
            confidence = float(probabilities[predicted_indices[row_index]])
            anomaly_score = float(anomaly_scores[row_index])
            explanation = self._explain_one(
                X[row_index], predicted, confidence, probabilities, anomaly_score
            )
            results.append(
                {
                    "anomaly_score": round(anomaly_score, 4),
                    "is_anomaly": bool(raw[row_index] > 0.0),
                    "predicted_label": predicted,
                    "classifier_confidence": round(confidence, 4),
                    "probabilities": {
                        label: round(float(probabilities[idx]), 4)
                        for idx, label in enumerate(self.classes_)
                    },
                    "explanation": explanation,
                }
            )
        return results

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------
    def model_info(self) -> dict[str, Any]:
        importances = [
            {
                "feature": name,
                "label": FEATURE_LABELS[name],
                "description": FEATURE_DESCRIPTIONS[name],
                "importance": self.feature_importances_[name],
            }
            for name in sorted(FEATURE_NAMES, key=lambda key: self.feature_importances_[key], reverse=True)
        ]
        return {
            "classifier": "RandomForestClassifier",
            "anomaly_detector": "IsolationForest",
            "trained_at": self.trained_at,
            "training_samples": self.training_samples,
            "test_samples": self.test_samples,
            "classes": self.classes_,
            "metrics": self.metrics_,
            "confusion_matrix": self.confusion_matrix_,
            "feature_importances": importances,
            "feature_contract": [
                {"name": feature, "label": FEATURE_LABELS[feature], "description": FEATURE_DESCRIPTIONS[feature]}
                for feature in FEATURE_NAMES
            ],
            "anomaly": {
                "trained_on": f"benign-only training rows ({self.samples_per_class * 3 // 4}+ samples)",
                "contamination": 0.06,
                "score_threshold": 0.5,
                "score_calibration": "raw -decision_function centred on the 95th percentile of benign training scores",
                "alert_threshold": 0.80,
            },
            "training_policy": "Deterministic synthetic dataset generated in-process (seed=42); no persisted artefacts.",
            "library_versions": {
                "scikit-learn": sklearn.__version__,
                "numpy": np.__version__,
            },
        }


@lru_cache(maxsize=1)
def get_detection_engine() -> DetectionEngine:
    return DetectionEngine()


def reset_detection_engine() -> None:
    get_detection_engine.cache_clear()
