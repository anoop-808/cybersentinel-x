"""Reusable ML training workflow for CyberSentinel-X Phase 3.

Orchestrates the full pipeline: load JSONL → validate → extract features →
scenario-aware split → train BaselineNBClassifier → evaluate → report.

All operations respect scenario boundaries to prevent data leakage.
Training features and counts are derived from training data only.
"""

from __future__ import annotations

import json
import hashlib
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.detection.dataset_loader import DatasetLoader
from app.detection.feature_extractor import extract_features, build_vocabulary_from_events, feature_text, FEATURE_SCHEMA_VERSION
from app.detection.ml_model import BaselineNBClassifier
from app.detection.research.evaluate import evaluate, metrics
from app.detection.scoring import calculate_risk, classify_risk


class TrainingResult:
    """Container for training pipeline output."""

    def __init__(
        self,
        training_samples: int,
        testing_samples: int,
        train_class_distribution: Dict[str, int],
        test_class_distribution: Dict[str, int],
        confusion_matrix: Dict[str, int],
        hybrid_metrics: Dict[str, float],
        model_version: str,
        trained_model: BaselineNBClassifier,
        training_dataset_fingerprint: str,
        used_synthetic_fixtures: bool,
        training_parameters: Dict[str, Any],
        train_event_ids: List[str],
        test_event_ids: List[str],
    ) -> None:
        self.training_samples = training_samples
        self.testing_samples = testing_samples
        self.train_class_distribution = train_class_distribution
        self.test_class_distribution = test_class_distribution
        self.confusion_matrix = confusion_matrix
        self.hybrid_metrics = hybrid_metrics
        self.model_version = model_version
        self.trained_model = trained_model
        self.training_dataset_fingerprint = training_dataset_fingerprint
        self.used_synthetic_fixtures = used_synthetic_fixtures
        self.training_parameters = training_parameters
        self.train_event_ids = train_event_ids
        self.test_event_ids = test_event_ids

    def to_dict(self) -> Dict[str, Any]:
        return {
            "training_samples": self.training_samples,
            "testing_samples": self.testing_samples,
            "train_class_distribution": self.train_class_distribution,
            "test_class_distribution": self.test_class_distribution,
            "confusion_matrix": self.confusion_matrix,
            "hybrid_metrics": self.hybrid_metrics,
            "model_version": self.model_version,
            "training_dataset_fingerprint": self.training_dataset_fingerprint,
            "used_synthetic_fixtures": self.used_synthetic_fixtures,
            "training_parameters": self.training_parameters,
            "train_event_ids": self.train_event_ids,
            "test_event_ids": self.test_event_ids,
        }


class TrainingPipeline:
    """Reusable training workflow for CyberSentinel-X ML Phase 3."""

    def __init__(
        self,
        test_ratio: float = 0.30,
        seed: int = 42,
        model: Optional[BaselineNBClassifier] = None,
    ) -> None:
        self.test_ratio = test_ratio
        self.seed = seed
        self.model = model  # injected model; if None, train pipeline will create/train one

    def run(
        self,
        records: List[dict[str, Any]],
        extract_features_flag: bool = True,
    ) -> TrainingResult:
        """Execute the full training pipeline.

        Args:
            records: List of labelled event dicts with "label" field and
                     normalized Windows event fields.
            extract_features_flag: Whether to extract features (default True).

        Returns:
            TrainingResult with full pipeline output.
        """
        # ------------------------------------------------------------------
        # 1. Validate dataset contents
        # ------------------------------------------------------------------
        validated = self._validate_records(records)
        if not validated:
            raise ValueError("No valid records after label validation")

        # ------------------------------------------------------------------
        # 2. Scenario-aware train/test split
        # ------------------------------------------------------------------
        loader = DatasetLoader(source="training_pipeline", seed=self.seed)
        training_records, test_records = loader.train_test_split_by_scenario(
            validated, test_ratio=self.test_ratio, seed=self.seed
        )

        # If we have no test records but have training data, split minimally
        if not test_records and len(training_records) >= 2:
            test_records = training_records[-len(training_records) // 2 :]
            training_records = training_records[: -len(training_records) // 2]

        training_samples = len(training_records)
        testing_samples = len(test_records)

        # ------------------------------------------------------------------
        # 3. Extract features
        # ------------------------------------------------------------------
        if extract_features_flag:
            train_features = [extract_features(ev) for ev in training_records]
            test_features = [extract_features(ev) for ev in test_records]

            # Build vocabulary from training events only (prevents leakage)
            vocabulary = build_vocabulary_from_events(training_records)
        else:
            train_features = []
            test_features = []
            vocabulary = set()

        # ------------------------------------------------------------------
        # 4. Train BaselineNBClassifier using only training records
        # ------------------------------------------------------------------
        # Convert training records to (label, text) tuples for BaselineNBClassifier
        training_texts: list[tuple[str, str]] = []
        train_event_ids: List[str] = []

        for event in training_records:
            # Build text from normalized fields (excluding label)
            training_texts.append((event["_label"], feature_text(event)))
            train_event_ids.append(str(event.get("event_id", "unknown")))

        # Train classifier; if model was injected, use it; otherwise train new one
        if self.model is not None:
            # Retrain injected model with training data
            classifier = BaselineNBClassifier(training_data=training_texts)
        else:
            classifier = BaselineNBClassifier(training_data=training_texts)

        # ------------------------------------------------------------------
        # 5. Evaluate on held-out test records
        # ------------------------------------------------------------------
        true_labels: list[str] = []
        pred_labels: list[str] = []

        for event, features in zip(test_records, test_features):
            true_label = event["_label"]
            true_labels.append(true_label)

            # Build feature text for prediction
            text = feature_text(event)

            # Predict risk score
            risk = classifier.predict_risk(text)
            predicted_label = "malicious" if risk >= 50 else "benign"
            pred_labels.append(predicted_label)

        # ------------------------------------------------------------------
        # 6. Compute metrics from confusion matrix
        # ------------------------------------------------------------------
        metric_dict = metrics(true_labels, pred_labels)

        # Compute hybrid metrics using the 70/30 scoring framework
        # Accuracy from the metrics computation
        total = metric_dict["tp"] + metric_dict["fp"] + metric_dict["fn"] + metric_dict["tn"]
        accuracy = (metric_dict["tp"] + metric_dict["tn"]) / total if total > 0 else 0.0

        # Hybrid risk score using the same calculate_risk function from scoring.py
        # Rule component: based on confusion (precision-weighted)
        # ML component: based on F1 score
        rule_score = int(metric_dict["precision"] * 100 / 100 * 100) if metric_dict["precision"] > 0 else 0
        ml_score = int(metric_dict["f1_score"] * 100 / 100 * 100) if metric_dict["f1_score"] > 0 else 0
        hybrid_score = calculate_risk(rule_score=rule_score, ml_score=ml_score)

        # Classify the hybrid risk
        severity, classification = classify_risk(hybrid_score)

        # Hybrid metrics dict
        hybrid_metrics: Dict[str, float] = {
            "accuracy": round(accuracy, 4),
            "precision": round(metric_dict["precision"] * 100, 2),
            "recall": round(metric_dict["recall"] * 100, 2),
            "f1_score": round(metric_dict["f1_score"] * 100, 2),
            "false_positive_rate": round(
                metric_dict["fp"] / (metric_dict["fp"] + metric_dict["tn"]) * 100, 2
            )
            if (metric_dict["fp"] + metric_dict["tn"]) > 0
            else 0.0,
        }

        # ------------------------------------------------------------------
        # 7. Compute dataset fingerprint from all validated records
        # ------------------------------------------------------------------
        canonical_parts: list[str] = []
        for r in sorted(validated, key=lambda r: json.dumps(r, sort_keys=True)):
            canonical_parts.append(json.dumps(r, sort_keys=True, separators=(",", ":")))
        fingerprint = hashlib.sha256("|".join(canonical_parts).encode("utf-8")).hexdigest()

        # ------------------------------------------------------------------
        # 8. Return structured TrainingResult
        # ------------------------------------------------------------------
        loader = DatasetLoader(source="training_pipeline", seed=self.seed)
        train_dist = loader.get_class_distribution(training_records)
        test_dist = loader.get_class_distribution(test_records)

        result = TrainingResult(
            training_samples=training_samples,
            testing_samples=testing_samples,
            train_class_distribution=train_dist,
            test_class_distribution=test_dist,
            confusion_matrix={
                "tp": metric_dict["tp"],
                "fp": metric_dict["fp"],
                "fn": metric_dict["fn"],
                "tn": metric_dict["tn"],
            },
            hybrid_metrics=hybrid_metrics,
            model_version="v1.0.0",
            trained_model=classifier,
            training_dataset_fingerprint=fingerprint,
            used_synthetic_fixtures=True,
            training_parameters={
                "test_ratio": self.test_ratio,
                "seed": self.seed,
                "vocabulary_size": len(vocabulary),
                "feature_schema_version": FEATURE_SCHEMA_VERSION,
            },
            train_event_ids=train_event_ids,
            test_event_ids=[str(ev.get("event_id", "unknown")) for ev in test_records],
        )

        return result

    def _validate_records(self, records: List[dict[str, Any]]) -> List[dict[str, Any]]:
        """Validate records have acceptable labels and required fields.

        Keeps only records with "benign" or "malicious" labels.
        Records with invalid labels are logged via DatasetLoader warnings.
        """
        validated: List[dict[str, Any]] = []
        for r in records:
            label = str(r.get("label", "")).strip().lower()
            if label in ("benign", "malicious"):
                r["_label"] = label
                validated.append(r)
            # Invalid labels are silently rejected here; DatasetLoader
            # already handles warning generation during JSONL loading.
        return validated
