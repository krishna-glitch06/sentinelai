"""ML detection engine tests: classifier quality, anomaly detector, explainability."""

from __future__ import annotations

from typing import Any

import pytest

from app.core.constants import CLASSIFIER_CLASSES, FEATURE_NAMES
from app.services.ml.engine import DetectionEngine, get_detection_engine, reset_detection_engine
from app.services.ml.synthetic import generate_training_data


def features(**overrides: float) -> dict[str, float]:
    """A generic benign-looking feature row that tests override per attack class."""

    base: dict[str, float] = {
        "failed_logins_5m": 0.0,
        "login_success_after_fail": 0.0,
        "distinct_dest_ports_5m": 2.0,
        "distinct_destinations_5m": 1.0,
        "connection_count_5m": 2.0,
        "bytes_out_mb": 2.0,
        "bytes_in_mb": 8.0,
        "out_in_ratio": 0.25,
        "duration_sec": 30.0,
        "dest_port_risk": 0.4,
        "privileged_action": 0.0,
        "suspicious_process_score": 0.0,
        "web_attack_score": 0.0,
        "off_hours": 0.0,
        "external_source": 0.25,
        "auth_failure_ratio_5m": 0.0,
        "unique_users_5m": 1.0,
    }
    base.update(overrides)
    assert set(base) == set(FEATURE_NAMES)
    return base


PROTOTYPES: dict[str, dict[str, float]] = {
    "benign": features(),
    "port_scan": features(
        distinct_dest_ports_5m=20.0, connection_count_5m=2.0, bytes_out_mb=0.01, bytes_in_mb=0.01,
        out_in_ratio=1.0, duration_sec=1.0, dest_port_risk=0.7, external_source=1.0, unique_users_5m=0.0,
    ),
    "web_attack": features(
        web_attack_score=1.0, connection_count_5m=3.0, bytes_out_mb=0.1, bytes_in_mb=0.4,
        duration_sec=0.5, external_source=1.0,
    ),
    "brute_force": features(
        failed_logins_5m=12.0, unique_users_5m=4.0, distinct_dest_ports_5m=1.0, connection_count_5m=6.0,
        duration_sec=5.0, dest_port_risk=0.8, external_source=1.0, auth_failure_ratio_5m=1.0,
    ),
    "privilege_escalation": features(
        privileged_action=1.0, suspicious_process_score=0.9, connection_count_5m=2.0, external_source=0.0,
        duration_sec=20.0,
    ),
    "lateral_movement": features(
        distinct_destinations_5m=5.0, distinct_dest_ports_5m=4.0, connection_count_5m=3.0, dest_port_risk=0.8,
        privileged_action=1.0, suspicious_process_score=0.5, external_source=0.0,
    ),
    "malware_beacon": features(
        connection_count_5m=20.0, distinct_dest_ports_5m=1.0, bytes_out_mb=2.0, bytes_in_mb=3.0,
        out_in_ratio=0.667, duration_sec=1.5, external_source=0.0,
    ),
    "data_exfiltration": features(
        bytes_out_mb=400.0, bytes_in_mb=2.0, out_in_ratio=100.0, duration_sec=300.0, connection_count_5m=3.0,
        distinct_dest_ports_5m=1.0, external_source=0.0,
    ),
}


@pytest.fixture(scope="module")
def trained() -> DetectionEngine:
    return DetectionEngine()


def test_training_data_is_deterministic_and_covers_all_classes() -> None:
    X1, y1 = generate_training_data(samples_per_class=20, seed=7)
    X2, y2 = generate_training_data(samples_per_class=20, seed=7)
    assert (X1 == X2).all()
    assert y1 == y2
    assert len(y1) == 20 * len(CLASSIFIER_CLASSES)
    assert set(y1) == set(CLASSIFIER_CLASSES)
    assert X1.shape[1] == len(FEATURE_NAMES)


def test_holdout_metrics_are_strong(trained: DetectionEngine) -> None:
    metrics = trained.metrics_
    assert trained.training_samples == 320 * len(CLASSIFIER_CLASSES)
    assert trained.test_samples == int(0.25 * trained.training_samples)
    assert metrics["accuracy"] >= 0.95
    assert metrics["precision_macro"] >= 0.95
    assert metrics["recall_macro"] >= 0.95
    assert metrics["f1_macro"] >= 0.95
    assert len(metrics["per_class"]) == len(CLASSIFIER_CLASSES)
    for entry in metrics["per_class"]:
        assert entry["support"] > 0
        assert entry["f1"] >= 0.9


def test_confusion_matrix_shape_and_diagonal_dominance(trained: DetectionEngine) -> None:
    matrix = trained.confusion_matrix_
    labels = matrix["labels"]
    assert labels == trained.classes_
    assert len(labels) == len(CLASSIFIER_CLASSES)
    assert len(matrix["matrix"]) == len(labels)
    correct = sum(matrix["matrix"][i][i] for i in range(len(labels)))
    total = sum(sum(row) for row in matrix["matrix"])
    assert total == trained.test_samples
    assert correct / total >= 0.95


@pytest.mark.parametrize("label", list(PROTOTYPES))
def test_analyze_identifies_prototype_activity(trained: DetectionEngine, label: str) -> None:
    result = trained.analyze([PROTOTYPES[label]])[0]
    assert result["predicted_label"] == label
    assert result["classifier_confidence"] >= 0.7
    assert 0.0 <= result["anomaly_score"] <= 1.0
    assert isinstance(result["is_anomaly"], bool)


def test_analyze_batch_is_aligned_and_empty_safe(trained: DetectionEngine) -> None:
    assert trained.analyze([]) == []
    names = list(PROTOTYPES)
    results = trained.analyze([PROTOTYPES[name] for name in names])
    assert len(results) == len(names)
    for name, result in zip(names, results, strict=True):
        assert result["predicted_label"] == name
        assert set(result["probabilities"]) == set(trained.classes_)
        assert result["probabilities"][name] == pytest.approx(max(result["probabilities"].values()), abs=1e-4)
        assert result["classifier_confidence"] == pytest.approx(result["probabilities"][name], abs=1e-4)


def test_anomaly_detector_flags_attack_behaviour_but_not_benign_baseline(trained: DetectionEngine) -> None:
    results = trained.analyze([PROTOTYPES[name] for name in PROTOTYPES])
    by_label = {name: result for name, result in zip(PROTOTYPES, results, strict=True)}
    assert by_label["benign"]["is_anomaly"] is False
    assert by_label["benign"]["anomaly_score"] < 0.5
    # Large exfiltration / brute force also stands out as anomalous to IsolationForest.
    assert by_label["data_exfiltration"]["is_anomaly"] is True
    assert by_label["data_exfiltration"]["anomaly_score"] >= 0.6
    assert by_label["brute_force"]["anomaly_score"] >= 0.5


def test_explanations_use_occlusion_for_attacks(trained: DetectionEngine) -> None:
    result = trained.analyze([PROTOTYPES["data_exfiltration"]])[0]
    explanation: dict[str, Any] = result["explanation"]
    assert explanation["method"] == "occlusion"
    assert explanation["impact_kind"] == "probability_delta"
    assert explanation["predicted_label"] == "data_exfiltration"
    assert explanation["top_features"], "expected at least one contributing feature"
    top = explanation["top_features"][0]
    for key in ("feature", "label", "value", "baseline", "impact", "z_score", "direction"):
        assert key in top
    assert top["feature"] == "bytes_out_mb"
    assert top["impact"] > 0
    assert top["direction"] == "increases risk"
    assert "data exfiltration" in explanation["summary"].lower()
    assert "confidence" in explanation["summary"].lower()
    assert explanation["baseline"] == "median benign training profile"
    assert len(explanation["top_features"]) <= 5
    # Deltas are sorted by absolute impact.
    impacts = [abs(item["impact"]) for item in explanation["top_features"]]
    assert impacts == sorted(impacts, reverse=True)


def test_explanations_use_z_scores_for_benign_rows(trained: DetectionEngine) -> None:
    explanation = trained.analyze([PROTOTYPES["benign"]])[0]["explanation"]
    assert explanation["method"] == "z_score_deviation"
    assert explanation["impact_kind"] == "z_score"
    assert explanation["predicted_label"] == "benign"
    assert explanation["baseline"] == "benign training mean / std"
    assert explanation["top_features"]
    assert "no known attack pattern matched" in explanation["summary"]
    for key in ("feature", "label", "value", "baseline", "impact", "z_score", "direction"):
        assert key in explanation["top_features"][0]


def test_model_info_contract(trained: DetectionEngine) -> None:
    info = trained.model_info()
    assert info["classifier"] == "RandomForestClassifier"
    assert info["anomaly_detector"] == "IsolationForest"
    assert info["classes"] == trained.classes_
    assert [item["name"] for item in info["feature_contract"]] == list(FEATURE_NAMES)
    importances = info["feature_importances"]
    assert [item["feature"] for item in importances] == sorted(
        FEATURE_NAMES, key=lambda name: trained.feature_importances_[name], reverse=True
    )
    assert sum(trained.feature_importances_.values()) == pytest.approx(1.0, abs=0.01)
    assert set(info["anomaly"]) >= {"trained_on", "contamination", "score_threshold", "alert_threshold"}
    assert info["trained_at"]
    assert info["library_versions"]["scikit-learn"]


def test_engines_with_the_same_seed_are_deterministic(trained: DetectionEngine) -> None:
    again = DetectionEngine()
    first = trained.analyze([PROTOTYPES["brute_force"], PROTOTYPES["malware_beacon"]])
    second = again.analyze([PROTOTYPES["brute_force"], PROTOTYPES["malware_beacon"]])
    for left, right in zip(first, second, strict=True):
        assert left["predicted_label"] == right["predicted_label"]
        assert left["classifier_confidence"] == right["classifier_confidence"]
        assert left["anomaly_score"] == right["anomaly_score"]
        assert left["is_anomaly"] == right["is_anomaly"]


def test_singleton_accessor_caches_and_resets(trained: DetectionEngine) -> None:
    reset_detection_engine()
    first = get_detection_engine()
    second = get_detection_engine()
    assert first is second
    assert first.training_samples == 320 * len(CLASSIFIER_CLASSES)
    reset_detection_engine()
