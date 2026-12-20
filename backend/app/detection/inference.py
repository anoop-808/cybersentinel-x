"""Model inference for CyberSentinel-X ML Phase 3.

Supports:
- Loading a previously saved BaselineNBClassifier from JSON artifact.
- Predicting risk for new normalized events.
- Handling unseen features safely (ignored via Laplace smoothing).
- Returning prediction score and model metadata.
- Clearly identifying when a trained model is unavailable (raises explicit error).

Never silently substitutes the hardcoded TRAINING fallback while claiming
to use a persisted trained model.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from app.detection.feature_extractor import FEATURE_SCHEMA_VERSION, feature_text
from app.detection.ml_model import BaselineNBClassifier
from app.detection.persistence import ModelPersistence, ModelArtifactError


class InferenceResult:
    """Result container for a single prediction request."""

    def __init__(
        self,
        prediction: str,
        risk_score: int | None,
        metadata: Dict[str, Any],
        model_available: bool,
    ) -> None:
        self.prediction = prediction
        self.risk_score = risk_score
        self.metadata = metadata
        self.model_available = model_available

    def to_dict(self) -> Dict[str, Any]:
        return {
            "prediction": self.prediction,
            "risk_score": self.risk_score,
            "metadata": self.metadata,
            "model_available": self.model_available,
            "inference_status": self.metadata.get("inference_status", "available" if self.model_available else "unavailable"),
        }


class ModelInference:
    """Handle prediction using a loaded or freshly trained BaselineNBClassifier."""

    def __init__(
        self,
        persistence: ModelPersistence | None = None,
        classifier: BaselineNBClassifier | None = None,
    ) -> None:
        self.persistence = persistence or ModelPersistence()
        self.classifier = classifier  # Injected trained classifier

    def load_model(self, model_path: Path | str) -> Tuple[bool, str]:
        """Attempt to load a saved model from the given path.

        Returns:
            (model_available, message) tuple.
            message describes the result or error.
        """
        path = Path(model_path)

        if not path.exists():
            return False, f"Model file not found: {path}"

        try:
            classifier = self.persistence.load(path)
            self.classifier = classifier
            return True, f"Model loaded successfully from {path}"
        except ModelArtifactError as exc:
            return False, f"Invalid model artifact: {exc}"
        except Exception as exc:
            return False, f"Failed to load model: {exc}"

    def predict(self, event: dict[str, Any]) -> InferenceResult:
        """Predict risk for a single normalized event.

        Args:
            event: Dict with normalized Windows event fields:
                   event_type, event_id, process_name, parent_process,
                   command_line, user_name, computer, destination_ip,
                   destination_port.

        Returns:
            InferenceResult with prediction, risk score, and metadata.
            model_available is False if no classifier has been loaded/trained.
        """
        # Determine if we have a trained model available
        model_available = self.classifier is not None

        if not model_available:
            # No trained model - return clear indication
            return InferenceResult(
                prediction="unknown",
                risk_score=None,
                metadata={"reason": "no_trained_model_available", "inference_status": "unavailable"},
                model_available=False,
            )

        # Extract features from the event (same fields as training)
        text = feature_text(event)

        # Predict risk using the classifier
        risk_score = self.classifier.predict_risk(text)

        # Convert risk score to label classification
        # risk >= 50 -> malicious, < 50 -> benign (matching training pipeline convention)
        prediction = "malicious" if risk_score >= 50 else "benign"

        # Build metadata
        metadata: Dict[str, Any] = {
            "risk_score": risk_score,
            "prediction": prediction,
            "model_version": getattr(self.classifier, "model_metadata", {}).get("version", "unknown"),
            "model_id": getattr(self.classifier, "model_metadata", {}).get("model_id", "unknown"),
            "dataset_fingerprint": getattr(self.classifier, "model_metadata", {}).get("dataset_fingerprint", ""),
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "vocabulary_size": len(getattr(self.classifier, "vocab", set())),
            "model_available": True,
            "inference_status": "available",
        }

        return InferenceResult(
            prediction=prediction,
            risk_score=risk_score,
            metadata=metadata,
            model_available=True,
        )

    def predict_with_metadata(
        self, event: dict[str, Any]
    ) -> Dict[str, Any]:
        """Predict risk for a single event, returning full metadata dict.

        Convenience method that returns the same dict as InferenceResult.to_dict()
        but without the InferenceResult wrapper.
        """
        result = self.predict(event)
        return result.to_dict()
