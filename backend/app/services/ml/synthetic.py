"""Synthetic, reproducible training dataset for the SentinelAI ML models.

The generator encodes domain knowledge about what each attack class tends to
look like in normalized log/flow feature space. It is intentionally transparent
so reviewers can audit class assumptions; it is *not* a substitute for tuning on
real environment telemetry. ``scripts/train_models.py`` can be used to compare
against customer-supplied labelled data.
"""

from __future__ import annotations

import numpy as np

from app.core.constants import CLASSIFIER_CLASSES, FEATURE_NAMES


def _ratio(bytes_out_mb: float, bytes_in_mb: float) -> float:
    return round(min(100.0, (bytes_out_mb * 1_000_000.0) / max(bytes_in_mb * 1_000_000.0, 10_000.0)), 3)


def _row(**values: float) -> list[float]:
    return [float(values.get(name, 0.0)) for name in FEATURE_NAMES]


def _benign(rng: np.random.Generator) -> list[float]:
    privileged = 1.0 if rng.random() < 0.12 else 0.0
    bytes_out = float(rng.uniform(0.005, 8.0))
    if rng.random() < 0.03:
        bytes_out = float(rng.uniform(8.0, 35.0))
    bytes_in = float(rng.uniform(0.005, 40.0))
    if rng.random() < 0.10:
        bytes_in = float(rng.uniform(40.0, 250.0))
    failed = int(rng.choice([0, 0, 0, 1, 1, 2]))
    users = int(rng.choice([0, 1, 1, 1, 2]))
    return _row(
        failed_logins_5m=failed,
        login_success_after_fail=0.0,
        distinct_dest_ports_5m=int(rng.integers(1, 4)),
        distinct_destinations_5m=int(rng.integers(1, 3)),
        connection_count_5m=int(rng.integers(1, 6)),
        bytes_out_mb=round(bytes_out, 3),
        bytes_in_mb=round(bytes_in, 3),
        out_in_ratio=_ratio(bytes_out, bytes_in),
        duration_sec=round(float(rng.uniform(0.05, 240.0)), 2),
        dest_port_risk=float(rng.choice([0.3, 0.4, 0.6, 0.8], p=[0.2, 0.45, 0.22, 0.13])),
        privileged_action=privileged,
        suspicious_process_score=0.0,
        web_attack_score=0.0,
        off_hours=float(rng.random() < 0.12),
        external_source=float(rng.random() < 0.25),
        auth_failure_ratio_5m=round(failed / max(1, failed + 4), 3) if failed else 0.0,
        unique_users_5m=float(users),
    )


def _port_scan(rng: np.random.Generator) -> list[float]:
    bytes_out = float(rng.uniform(0.0001, 0.05))
    bytes_in = float(rng.uniform(0.0001, 0.05))
    failed = int(rng.integers(0, 3))
    return _row(
        failed_logins_5m=failed,
        login_success_after_fail=0.0,
        distinct_dest_ports_5m=int(rng.integers(12, 90)),
        distinct_destinations_5m=int(rng.integers(1, 4)),
        connection_count_5m=int(rng.integers(1, 4)),
        bytes_out_mb=round(bytes_out, 5),
        bytes_in_mb=round(bytes_in, 5),
        out_in_ratio=_ratio(bytes_out, bytes_in),
        duration_sec=round(float(rng.uniform(0.01, 5.0)), 3),
        dest_port_risk=float(rng.choice([0.45, 0.7, 0.8, 0.9], p=[0.3, 0.2, 0.2, 0.3])),
        privileged_action=0.0,
        suspicious_process_score=float(rng.choice([0.0, 0.0, 0.5])),
        web_attack_score=0.0,
        off_hours=float(rng.random() < 0.35),
        external_source=float(rng.random() < 0.9),
        auth_failure_ratio_5m=round(failed / max(1, failed + 2), 3) if failed else 0.0,
        unique_users_5m=float(rng.choice([0, 0, 0, 1])),
    )


def _web_attack(rng: np.random.Generator) -> list[float]:
    bytes_out = float(rng.uniform(0.02, 3.0))
    bytes_in = float(rng.uniform(0.05, 8.0))
    return _row(
        failed_logins_5m=int(rng.integers(0, 3)),
        login_success_after_fail=0.0,
        distinct_dest_ports_5m=int(rng.integers(1, 4)),
        distinct_destinations_5m=1.0,
        connection_count_5m=int(rng.integers(1, 9)),
        bytes_out_mb=round(bytes_out, 3),
        bytes_in_mb=round(bytes_in, 3),
        out_in_ratio=_ratio(bytes_out, bytes_in),
        duration_sec=round(float(rng.uniform(0.05, 6.0)), 3),
        dest_port_risk=float(rng.choice([0.4, 0.4, 0.4, 0.45])),
        privileged_action=0.0,
        suspicious_process_score=float(rng.choice([0.0, 0.0, 0.1, 0.3])),
        web_attack_score=round(float(rng.uniform(0.6, 1.0)), 2),
        off_hours=float(rng.random() < 0.3),
        external_source=float(rng.random() < 0.9),
        auth_failure_ratio_5m=round(float(rng.uniform(0.0, 0.3)), 3),
        unique_users_5m=float(rng.choice([0, 0, 0, 1])),
    )


def _brute_force(rng: np.random.Generator) -> list[float]:
    failed = int(rng.integers(5, 75))
    bytes_out = float(rng.uniform(0.005, 0.4))
    bytes_in = float(rng.uniform(0.005, 0.4))
    success_after = 1.0 if rng.random() < 0.35 else 0.0
    return _row(
        failed_logins_5m=failed,
        login_success_after_fail=success_after,
        distinct_dest_ports_5m=1.0,
        distinct_destinations_5m=1.0,
        connection_count_5m=int(rng.integers(1, 12)),
        bytes_out_mb=round(bytes_out, 4),
        bytes_in_mb=round(bytes_in, 4),
        out_in_ratio=_ratio(bytes_out, bytes_in),
        duration_sec=round(float(rng.uniform(1.0, 120.0)), 2),
        dest_port_risk=float(rng.choice([0.6, 0.8, 0.9], p=[0.2, 0.5, 0.3])),
        privileged_action=0.0,
        suspicious_process_score=float(rng.choice([0.0, 0.0, 0.2])),
        web_attack_score=0.0,
        off_hours=float(rng.random() < 0.4),
        external_source=float(rng.random() < 0.9),
        auth_failure_ratio_5m=round(failed / (failed + success_after), 3),
        unique_users_5m=int(rng.integers(1, 6)),
    )


def _privilege_escalation(rng: np.random.Generator) -> list[float]:
    bytes_out = float(rng.uniform(0.005, 4.0))
    bytes_in = float(rng.uniform(0.005, 8.0))
    failed = int(rng.integers(0, 5))
    return _row(
        failed_logins_5m=failed,
        login_success_after_fail=1.0 if (failed >= 3 and rng.random() < 0.5) else 0.0,
        distinct_dest_ports_5m=int(rng.integers(1, 4)),
        distinct_destinations_5m=1.0,
        connection_count_5m=int(rng.integers(1, 5)),
        bytes_out_mb=round(bytes_out, 3),
        bytes_in_mb=round(bytes_in, 3),
        out_in_ratio=_ratio(bytes_out, bytes_in),
        duration_sec=round(float(rng.uniform(0.5, 400.0)), 2),
        dest_port_risk=float(rng.choice([0.1, 0.3, 0.4, 0.6, 0.8], p=[0.35, 0.2, 0.2, 0.15, 0.1])),
        privileged_action=1.0,
        suspicious_process_score=round(float(rng.uniform(0.5, 1.0)), 2),
        web_attack_score=0.0,
        off_hours=float(rng.random() < 0.4),
        external_source=float(rng.random() < 0.12),
        auth_failure_ratio_5m=round(failed / max(1, failed + 3), 3) if failed else 0.0,
        unique_users_5m=float(rng.choice([0, 1, 1, 1, 2])),
    )


def _lateral_movement(rng: np.random.Generator) -> list[float]:
    bytes_out = float(rng.uniform(0.005, 8.0))
    bytes_in = float(rng.uniform(0.005, 12.0))
    failed = int(rng.integers(0, 4))
    return _row(
        failed_logins_5m=failed,
        login_success_after_fail=1.0 if (failed >= 3 and rng.random() < 0.5) else 0.0,
        distinct_dest_ports_5m=int(rng.integers(2, 11)),
        distinct_destinations_5m=int(rng.integers(3, 11)),
        connection_count_5m=int(rng.integers(1, 6)),
        bytes_out_mb=round(bytes_out, 3),
        bytes_in_mb=round(bytes_in, 3),
        out_in_ratio=_ratio(bytes_out, bytes_in),
        duration_sec=round(float(rng.uniform(1.0, 300.0)), 2),
        dest_port_risk=float(rng.choice([0.4, 0.7, 0.8, 0.9], p=[0.2, 0.2, 0.3, 0.3])),
        privileged_action=float(rng.random() < 0.45),
        suspicious_process_score=round(float(rng.uniform(0.3, 0.9)), 2),
        web_attack_score=0.0,
        off_hours=float(rng.random() < 0.35),
        external_source=float(rng.random() < 0.1),
        auth_failure_ratio_5m=round(failed / max(1, failed + 3), 3) if failed else 0.0,
        unique_users_5m=float(rng.choice([1, 1, 1, 2])),
    )


def _malware_beacon(rng: np.random.Generator) -> list[float]:
    bytes_out = float(rng.uniform(0.02, 4.0))
    bytes_in = float(rng.uniform(0.02, 4.0))
    return _row(
        failed_logins_5m=int(rng.choice([0, 0, 0, 1])),
        login_success_after_fail=0.0,
        distinct_dest_ports_5m=int(rng.choice([1, 1, 1, 2])),
        distinct_destinations_5m=1.0,
        connection_count_5m=int(rng.integers(8, 42)),
        bytes_out_mb=round(bytes_out, 3),
        bytes_in_mb=round(bytes_in, 3),
        out_in_ratio=_ratio(bytes_out, bytes_in),
        duration_sec=round(float(rng.uniform(0.1, 10.0)), 2),
        dest_port_risk=float(rng.choice([0.3, 0.4, 0.4, 0.45, 0.8], p=[0.15, 0.4, 0.15, 0.2, 0.1])),
        privileged_action=float(rng.random() < 0.08),
        suspicious_process_score=float(rng.choice([0.0, 0.0, 0.1, 0.3])),
        web_attack_score=0.0,
        off_hours=float(rng.random() < 0.35),
        external_source=float(rng.random() < 0.08),
        auth_failure_ratio_5m=round(float(rng.uniform(0.0, 0.1)), 3),
        unique_users_5m=float(rng.choice([0, 0, 0, 1])),
    )


def _data_exfiltration(rng: np.random.Generator) -> list[float]:
    bytes_out = float(np.exp(rng.uniform(np.log(80.0), np.log(6000.0))))
    bytes_in = float(np.exp(rng.uniform(np.log(0.2), np.log(20.0))))
    ratio = _ratio(bytes_out, bytes_in)
    if ratio < 3.0:  # keep the class semantically consistent: large outbound imbalance
        bytes_in = max(0.2, bytes_out / float(rng.uniform(4.0, 25.0)))
        ratio = _ratio(bytes_out, bytes_in)
    return _row(
        failed_logins_5m=int(rng.choice([0, 0, 0, 1])),
        login_success_after_fail=0.0,
        distinct_dest_ports_5m=int(rng.choice([1, 1, 1, 2])),
        distinct_destinations_5m=1.0,
        connection_count_5m=int(rng.integers(1, 7)),
        bytes_out_mb=round(bytes_out, 2),
        bytes_in_mb=round(bytes_in, 2),
        out_in_ratio=ratio,
        duration_sec=round(float(rng.uniform(20.0, 3600.0)), 2),
        dest_port_risk=float(rng.choice([0.3, 0.4, 0.7, 0.8], p=[0.2, 0.35, 0.2, 0.25])),
        privileged_action=float(rng.random() < 0.1),
        suspicious_process_score=float(rng.choice([0.0, 0.0, 0.1, 0.3])),
        web_attack_score=0.0,
        off_hours=float(rng.random() < 0.45),
        external_source=float(rng.random() < 0.08),
        auth_failure_ratio_5m=round(float(rng.uniform(0.0, 0.15)), 3),
        unique_users_5m=float(rng.choice([0, 0, 1, 1])),
    )


_GENERATORS = {
    "benign": _benign,
    "port_scan": _port_scan,
    "web_attack": _web_attack,
    "brute_force": _brute_force,
    "privilege_escalation": _privilege_escalation,
    "lateral_movement": _lateral_movement,
    "malware_beacon": _malware_beacon,
    "data_exfiltration": _data_exfiltration,
}


def generate_training_data(
    samples_per_class: int = 320,
    seed: int = 42,
) -> tuple[np.ndarray, list[str]]:
    """Return ``(X, y)`` with features in :data:`FEATURE_NAMES` order."""

    rng = np.random.default_rng(seed)
    features: list[list[float]] = []
    labels: list[str] = []
    for label in CLASSIFIER_CLASSES:
        generator = _GENERATORS[label]
        for _ in range(samples_per_class):
            features.append(generator(rng))
            labels.append(label)
    matrix = np.asarray(features, dtype=float)
    return matrix, labels
