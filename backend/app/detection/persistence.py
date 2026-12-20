"""Safe model persistence for CyberSentinel-X ML Phase 3.

Uses versioned JSON for serializing BaselineNBClassifier state without pickle.
Supports validation before loading, corrupted file handling, and backward
compatibility with earlier model formats.

Artifact format (JSON):
{
    "version": "v1.0.0",
    "vocabulary": [...],
    "class_counts": {"benign": N, "malicious": M},
    "token_counts": {"benign": {"token": C, ...}, "malicious": {"token": C, ...}},
    "total": N + M,
    "feature_schema_version": "v1.0.0",
    "dataset_fingerprint": "sha256hex",
    "training_parameters": {"test_ratio": 0.3, "seed": 42},
    "train_class_distribution": {"benign": N, "malicious": M}
}
"""
from __future__ import annotations

import json
import hashlib
import os
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Optional

from app.detection.feature_extractor import FEATURE_SCHEMA_VERSION
from app.detection.ml_model import BaselineNBClassifier


class ModelArtifactError(Exception):
    """Raised when a model artifact is invalid or corrupted."""
    pass


class ModelPersistence:
    """Handle save/load of BaselineNBClassifier state using versioned JSON."""

    #: Model format version. Increment for incompatible changes.
    VERSION = "v1.0.0"

    #: Feature schema version describing which fields tokenize into features.
    FEATURE_SCHEMA_VERSION = FEATURE_SCHEMA_VERSION

    #: Default save path suffix.
    DEFAULT_EXT = ".json.model"

    def __init__(self, model_path: Path | str | None = None) -> None:
        self.model_path = Path(model_path) if model_path else Path("model.json.model")

    # ------------------------------------------------------------------
    # Save: write classifier state to JSON file using atomic write
    # ------------------------------------------------------------------
    def save(self, classifier: BaselineNBClassifier, metadata: Dict[str, Any] | None = None) -> Path:
        """Save classifier state to a JSON file atomically.

        Args:
            classifier: The BaselineNBClassifier instance to persist.
            metadata: Optional extra metadata to include in the artifact.

        Returns:
            Path to the saved file.
        """
        # Build the artifact dict from classifier state
        artifact = self._build_artifact(classifier, metadata)

        # Atomic write: write to temp file then rename
        target = self.model_path
        temp_path = target.with_suffix(".tmp")

        try:
            with open(temp_path, "w", encoding="utf-8") as f:
                json.dump(artifact, f, indent=2, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp_path, target)
        except Exception:
            # Clean up temp file if something went wrong
            if temp_path.exists():
                temp_path.unlink()
            raise

        return target

    # ------------------------------------------------------------------
    # Load: read and validate classifier state from JSON file
    # ------------------------------------------------------------------
    def load(self, path: Path | str | None = None) -> BaselineNBClassifier:
        """Load a BaselineNBClassifier from a saved JSON artifact.

        Validates the artifact before loading. Raises ModelArtifactError
        if the file is missing, corrupted, or has an unsupported version.

        Args:
            path: Path to the model file. Uses self.model_path if None.

        Returns:
            A BaselineNBClassifier instance loaded from the artifact.

        Raises:
            ModelArtifactError: If the file is missing, corrupted, or unsupported.
        """
        target = Path(path) if path else self.model_path

        if not target.exists():
            raise ModelArtifactError(f"Model file not found: {target}")

        if not target.name.endswith(".json.model") and not target.suffix == ".json":
            raise ModelArtifactError(
                f"Model file has unexpected extension: {target.name}"
            )

        try:
            with open(target, "r", encoding="utf-8") as f:
                raw = f.read()
            artifact = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ModelArtifactError(f"Corrupted JSON in {target}: {exc}") from exc

        # Validate artifact version and structure
        self._validate_artifact(artifact)

        # Reconstruct classifier from saved state
        classifier = BaselineNBClassifier(training_data=[])
        # We need to manually set the internal state
        classifier.vocab = set(artifact.get("vocabulary", []))
        classifier.class_counts = Counter(artifact.get("class_counts", {"benign": 0, "malicious": 0}))
        classifier.token_counts = {
            "benign": Counter(artifact.get("token_counts", {}).get("benign", {})),
            "malicious": Counter(artifact.get("token_counts", {}).get("malicious", {})),
        }
        classifier.total = artifact.get("total", 0)
        classifier.model_metadata = artifact

        return classifier

    # ------------------------------------------------------------------
    # Validate artifact structure before loading
    # ------------------------------------------------------------------
    def _validate_artifact(self, artifact: Dict[str, Any]) -> None:
        """Validate that a loaded artifact has the expected structure.

        Checks:
        - version field matches expected format
        - required fields are present
        - data types are correct
        - Raises ModelArtifactError on any failure.
        """
        version = artifact.get("version", "")
        if version != self.VERSION and not version.startswith("v0."):
            # Allow v0.x for backward compatibility
            raise ModelArtifactError(
                f"Unsupported model version: {version}. Expected {self.VERSION} or v0.x."
            )

        # Check required fields
        required_top = ["version", "vocabulary", "class_counts", "token_counts", "total", "feature_schema_version", "dataset_fingerprint", "model_id"]
        for field in required_top:
            if field not in artifact:
                raise ModelArtifactError(f"Missing required field in artifact: {field}")
        if artifact["feature_schema_version"] != self.FEATURE_SCHEMA_VERSION:
            raise ModelArtifactError(f"Feature schema mismatch: {artifact['feature_schema_version']}")
        if not isinstance(artifact["dataset_fingerprint"], str) or len(artifact["dataset_fingerprint"]) != 64:
            raise ModelArtifactError("dataset_fingerprint must be a SHA-256 hex string.")

        # Validate vocabulary is a list/iterable of strings
        vocab = artifact.get("vocabulary", [])
        if not isinstance(vocab, list):
            raise ModelArtifactError("Vocabulary must be a list of strings.")

        # Validate class_counts has benign and malicious entries
        class_counts = artifact.get("class_counts", {})
        if not isinstance(class_counts, dict):
            raise ModelArtifactError("class_counts must be a dict.")
        if "benign" not in class_counts or "malicious" not in class_counts:
            raise ModelArtifactError("class_counts must contain 'benign' and 'malicious' keys.")

        # Validate token_counts structure
        token_counts = artifact.get("token_counts", {})
        if not isinstance(token_counts, dict):
            raise ModelArtifactError("token_counts must be a dict of {label: {token: count}}.")

        # Validate total matches sum of class_counts
        total = artifact.get("total", 0)
        expected_total = sum(class_counts.values())
        if total != expected_total:
            raise ModelArtifactError(
                f"total ({total}) does not match sum of class_counts ({expected_total})."
            )

    # ------------------------------------------------------------------
    # Build artifact dict from classifier state
    # ------------------------------------------------------------------
    def _build_artifact(
        self, classifier: BaselineNBClassifier, metadata: Dict[str, Any] | None = None
    ) -> Dict[str, Any]:
        """Build a versioned artifact dict from a BaselineNBClassifier instance.

        Includes:
        - version and feature_schema_version
        - vocabulary set as sorted list
        - class_counts Counter
        - token_counts Counter per class
        - total training samples
        - feature schema version
        - dataset fingerprint (if available in metadata)
        - training parameters (if available in metadata)
        - train/class distribution metadata (if available)
        """
        artifact: Dict[str, Any] = {
            "version": self.VERSION,
            "feature_schema_version": self.FEATURE_SCHEMA_VERSION,
            "vocabulary": sorted(classifier.vocab),
            "class_counts": {
                "benign": classifier.class_counts.get("benign", 0),
                "malicious": classifier.class_counts.get("malicious", 0),
            },
            "token_counts": {
                "benign": dict(classifier.token_counts.get("benign", Counter())),
                "malicious": dict(classifier.token_counts.get("malicious", Counter())),
            },
            "total": classifier.total,
            "model_id": "baseline-nb",
            "dataset_fingerprint": "",
        }

        # Add any extra metadata
        if metadata:
            artifact.update(metadata)

        return artifact
