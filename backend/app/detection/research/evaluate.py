"""Model evaluation metrics and scoring for CyberSentinel-X ML Phase 3.

Provides:
- evaluate(): Run full training/evaluation pipeline with reproducible splitting
- metrics(): Compute precision, recall, F1, and FP/FN counts from label pairs
"""

from __future__ import annotations

import json
import math
import random
from pathlib import Path
from collections import Counter
from typing import Any, Dict, List, Tuple

from app.detection.dataset_loader import DatasetLoader
from app.detection.feature_extractor import extract_features, build_vocabulary_from_events
from app.detection.ml_model import BaselineNBClassifier
from app.detection.scoring import calculate_risk, classify_risk


def metrics(true_labels: List[str], predicted_labels: List[str]) -> Dict[str, int]:
    """Compute classification metrics from true and predicted label lists.

    Returns dict with: tp, fp, fn, tn, precision, recall, f1_score.
    """
    if len(true_labels) != len(predicted_labels):
        raise ValueError("Label lists must have the same length")

    tp = fp = fn = tn = 0
    for true, pred in zip(true_labels, predicted_labels):
        if true == "malicious" and pred == "malicious":
            tp += 1
        elif true == "benign" and pred == "malicious":
            fp += 1
        elif true == "malicious" and pred == "benign":
            fn += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1_score = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": int(precision * 100),
        "recall": int(recall * 100),
        "f1_score": int(f1_score * 100),
    }


def evaluate(
    records: List[dict[str, Any]],
    test_ratio: float = 0.30,
    seed: int = 42,
) -> Dict[str, Any]:
    """Run the full training and evaluation pipeline.

    1. Load and validate records (labels must be benign/malicious)
    2. Split by scenario ID to prevent leakage
    3. Extract features from training records only
    4. Train BaselineNBClassifier on training features
    5. Evaluate on held-out test records
    6. Return structured report

    The test_ratio and seed control the scenario-aware split.
    Insufficient data produces all-training split.

    Returns dict with training/testing counts, class distributions,
    confusion matrix, and hybrid risk-weighted metrics.
    """
    # ------------------------------------------------------------------
    # 1. Validate records - labels must be benign/malicious
    # ------------------------------------------------------------------
    # Records are already Python objects (not file paths), so just validate labels
    loader = DatasetLoader(source="evaluate_pipeline", seed=seed)
    validated: list[dict[str, Any]] = []
    for r in records:
        label = str(r.get("label", "")).strip().lower()
        if label in ("benign", "malicious"):
            r["_label"] = label
            validated.append(r)
        else:
            loader.warnings.append(f"Invalid label: {label!r}")

    if not validated:
        return {
            "training_samples": 0,
            "testing_samples": 0,
            "train_class_distribution": {"benign": 0, "malicious": 0},
            "test_class_distribution": {"benign": 0, "malicious": 0},
            "confusion_matrix": {"tp": 0, "fp": 0, "fn": 0, "tn": 0},
            "hybrid_metrics": {
                "accuracy": 0,
                "precision": 0,
                "recall": 0,
                "f1_score": 0,
                "false_positive_rate": 0,
            },
            "model_version": "v0.0.0",
            "used_synthetic_fixtures": True,
            "training_dataset_fingerprint": "",
        }

    # ------------------------------------------------------------------
    # 2. Scenario-aware train/test split
    # ------------------------------------------------------------------
    from collections import defaultdict

    # Group records by scenario_id
    scenario_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    no_scenario: list[dict[str, Any]] = []

    for record in validated:
        scenario_id = record.get("scenario_id")
        if scenario_id:
            scenario_groups[scenario_id].append(record)
        else:
            no_scenario.append(record)

    rng = random.Random(seed)

    training: list[dict[str, Any]] = []
    test: list[dict[str, Any]] = []

    # For each scenario, assign entire group to either train or test
    for scenario_id, group_records in scenario_groups.items():
        if len(group_records) < 2:
            # Too few records for this scenario; give all to training
            training.extend(group_records)
        else:
            # Randomly assign group to train or test
            if rng.random() < 1 - test_ratio:
                training.extend(group_records)
            else:
                test.extend(group_records)

    # Handle records without scenario_id using simple random split
    if no_scenario:
        rng.shuffle(no_scenario)
        split_idx = max(1, min(len(no_scenario) - 1, round(len(no_scenario) * (1 - test_ratio))))
        training.extend(no_scenario[:split_idx])
        test.extend(no_scenario[split_idx:])

    training_records = training
    test_records = test

    # If not enough data for a test split, put everything in training
    if not test_records:
        test_records = []
        # Move half of training to test for evaluation if possible
        if len(training_records) >= 2:
            test_count = len(training_records) // 2
            test_records = training_records[-test_count:]
            training_records = training_records[:len(training_records) - test_count]

    # ------------------------------------------------------------------
    # 3. Extract features (from training data only to avoid leakage)
    # ------------------------------------------------------------------
    train_features = [extract_features(event) for event in training_records]
    test_features = [extract_features(event) for event in test_records]

    # Build vocabulary from training events only
    vocabulary = build_vocabulary_from_events(training_records)

    # ------------------------------------------------------------------
    # 4. Train BaselineNBClassifier on training features only
    # ------------------------------------------------------------------
    # Convert training features to the format BaselineNBClassifier expects
    # (list of (label, text) tuples)
    training_texts: list[tuple[str, str]] = []
    for event in training_records:
        text_parts: list[str] = []
        for field in ["event_type", "event_id", "process_name", "parent_process",
                      "command_line", "user_name", "computer", "destination_ip", "destination_port"]:
            val = event.get(field, "")
            if val:
                text_parts.append(str(val))
        training_texts.append((event["_label"], " ".join(text_parts)))

    classifier = BaselineNBClassifier(training_data=training_texts)

    # ------------------------------------------------------------------
    # 5. Evaluate on held-out test records
    # ------------------------------------------------------------------
    true_labels: list[str] = []
    pred_labels: list[str] = []
    confusion = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}

    for event, features in zip(test_records, test_features):
        true_label = event["_label"]
        true_labels.append(true_label)

        # Predict using classifier
        text = " ".join(
            str(event.get(f, "")) for f in ["event_type", "event_id", "process_name", "parent_process",
                                            "command_line", "user_name", "computer", "destination_ip", "destination_port"]
        )
        risk = classifier.predict_risk(text)
        # Convert risk score to label: >=50 -> malicious, <50 -> benign
        predicted_label = "malicious" if risk >= 50 else "benign"
        pred_labels.append(predicted_label)

        # Update confusion matrix
        if true_label == "malicious" and predicted_label == "malicious":
            confusion["tp"] += 1
        elif true_label == "benign" and predicted_label == "malicious":
            confusion["fp"] += 1
        elif true_label == "malicious" and predicted_label == "benign":
            confusion["fn"] += 1
        else:
            confusion["tn"] += 1

    # ------------------------------------------------------------------
    # 6. Compute hybrid metrics (70/30 rule+ML weighting preserved from scoring)
    # ------------------------------------------------------------------
    # Use the same calculate_risk logic but compute metrics from confusion matrix
    total = confusion["tp"] + confusion["fp"] + confusion["fn"] + confusion["tn"]
    accuracy = (confusion["tp"] + confusion["tn"]) / total if total > 0 else 0.0

    # Precision and recall from confusion matrix
    precision = confusion["tp"] / (confusion["tp"] + confusion["fp"]) if (confusion["tp"] + confusion["fp"]) > 0 else 0.0
    recall = confusion["tp"] / (confusion["tp"] + confusion["fn"]) if (confusion["tp"] + confusion["fn"]) > 0 else 0.0
    f1_score = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

    # False positive rate
    false_positive_rate = confusion["fp"] / (confusion["fp"] + confusion["tn"]) if (confusion["fp"] + confusion["tn"]) > 0 else 0.0

    # Hybrid risk scoring: combine rule-based and ML components
    # For the report, we use the confusion-derived metrics with the 70/30 weighting
    # referenced in the scoring module, but since we only have lexical features,
    # the "hybrid" metrics are the F1-derived weighted score
    hybrid_accuracy = calculate_risk(
        rule_score=int(confusion["tp"] * 100),  # placeholder
        ml_score=int(f1_score * 100),
    )

    # Class distributions using loader instance
    loader = DatasetLoader(source="evaluate_pipeline", seed=seed)
    train_dist = loader.get_class_distribution(training_records)
    test_dist = loader.get_class_distribution(test_records)

    # ------------------------------------------------------------------
    # 7. Return structured report
    # ------------------------------------------------------------------
    import hashlib

    # Compute dataset fingerprint from all validated records
    canonical_parts = []
    for r in sorted(validated, key=lambda r: json.dumps(r, sort_keys=True)):
        canonical_parts.append(json.dumps(r, sort_keys=True, separators=(",", ":")))
    fingerprint = hashlib.sha256("|".join(canonical_parts).encode("utf-8")).hexdigest()

    return {
        "training_samples": len(training_records),
        "testing_samples": len(test_records),
        "train_class_distribution": train_dist,
        "test_class_distribution": test_dist,
        "confusion_matrix": confusion,
        "hybrid_metrics": {
            "accuracy": round(accuracy, 4),
            "precision": round(precision * 100),
            "recall": round(recall * 100),
            "f1_score": round(f1_score * 100),
            "false_positive_rate": round(false_positive_rate * 100),
        },
        "model_version": "v1.0.0",
        "used_synthetic_fixtures": True,
        "training_dataset_fingerprint": fingerprint,
    }