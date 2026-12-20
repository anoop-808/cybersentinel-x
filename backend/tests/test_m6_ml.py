import json

import pytest

from app.detection.dataset_loader import DatasetLoader
from app.detection.engine import DetectionEngine
from app.detection.feature_extractor import FEATURE_SCHEMA_VERSION, extract_features, feature_text
from app.detection.inference import ModelInference
from app.detection.ml_model import BaselineNBClassifier
from app.detection.persistence import ModelArtifactError, ModelPersistence


FINGERPRINT = "a" * 64


def test_dataset_audit_keeps_unknown_labels_out_of_confirmed_classes():
    audit = DatasetLoader().audit([
        {"label": "benign", "event_id": "1", "scenario_id": "safe"},
        {"label": "malicious", "event_id": "2", "scenario_id": "attack"},
        {"label": "unknown", "event_id": "3"},
        {"event_id": "3"},
    ])
    assert audit["class_distribution"] == {"benign": 1, "malicious": 1}
    assert audit["unknown_or_unlabelled"] == 2
    assert audit["duplicate_count"] == 0


def test_features_are_deterministic_and_exclude_labels_hosts_and_accounts():
    event = {"source": "Windows", "channel": "Security", "event_id": "4625", "computer": "host-a", "user_name": "alice", "label": "malicious"}
    assert feature_text(event) == feature_text(dict(reversed(list(event.items()))))
    features = extract_features(event)
    assert {"host-a", "alice", "malicious"}.isdisjoint(features)


def test_persistence_requires_schema_and_provenance_and_round_trips(tmp_path):
    persistence = ModelPersistence(tmp_path / "model.json.model")
    classifier = BaselineNBClassifier([("benign", "service"), ("malicious", "powershell")])
    path = persistence.save(classifier, {"dataset_fingerprint": FINGERPRINT, "model_id": "test-nb"})
    loaded = persistence.load(path)
    assert loaded.model_metadata["feature_schema_version"] == FEATURE_SCHEMA_VERSION
    assert loaded.predict_risk("powershell") == classifier.predict_risk("powershell")

    artifact = json.loads(path.read_text())
    artifact["feature_schema_version"] = "wrong"
    path.write_text(json.dumps(artifact))
    with pytest.raises(ModelArtifactError, match="Feature schema mismatch"):
        persistence.load(path)


def test_missing_model_is_unavailable_not_a_benign_zero_score(tmp_path):
    result = ModelInference(ModelPersistence(tmp_path / "missing.json.model")).predict({"event_id": "4624"}).to_dict()
    assert result["model_available"] is False
    assert result["prediction"] == "unknown"
    assert result["risk_score"] is None
    assert result["inference_status"] == "unavailable"


def test_validated_model_is_identified_without_overwriting_sigma_findings(tmp_path):
    persistence = ModelPersistence(tmp_path / "model.json.model")
    persistence.save(BaselineNBClassifier([("benign", "service"), ("malicious", "powershell encodedcommand")]), {"dataset_fingerprint": FINGERPRINT, "model_id": "test-nb"})
    inference = ModelInference(persistence)
    assert inference.load_model(tmp_path / "model.json.model")[0]
    result = DetectionEngine(model=None, ml_inference=inference).analyze({"event_id": "4688", "process_name": "powershell.exe", "command_line": "encodedcommand"})
    assert any(finding["origin"] == "sigma" for finding in result["findings"])
    assert any(finding["origin"] == "ml" for finding in result["findings"])
    assert result["ml_result"]["metadata"]["model_id"] == "test-nb"
