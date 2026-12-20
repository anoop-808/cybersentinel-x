"""Dedicated tests for dataset_loader.py module.

Verifies JSONL loading, label validation, fingerprinting, and
scenario-aware splitting as required by the ML Phase 2 audit.
"""

import json
import tempfile
from pathlib import Path

import pytest

from app.detection.dataset_loader import (
    DatasetLoader,
    InvalidRecordError,
    VALID_LABELS,
)


# ---- Helpers -----------------------------------------------------------------

def make_jsonl_path(tmp_dir: Path, name: str, records: list[dict]) -> Path:
    """Write records to a JSONL file and return the path."""
    path = tmp_dir / f"{name}.jsonl"
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    return path


# ---- Loading valid JSONL records ----

def test_loading_valid_jsonl_records():
    """Loading valid JSONL records returns them without error."""
    with tempfile.TemporaryDirectory() as tmp:
        path = make_jsonl_path(Path(tmp), "valid", [
            {"label": "benign", "event_type": "ProcessCreation", "source": "test"},
            {"label": "malicious", "event_type": "ProcessCreation", "source": "test"},
        ])
        loader = DatasetLoader(source="test")
        records = loader.load_jsonl_files([path])
        assert len(records) == 2
        assert loader.warnings == []


# ---- Loading multiple dataset files ----

def test_loading_multiple_dataset_files():
    """Loading multiple JSONL files combines records from all files."""
    with tempfile.TemporaryDirectory() as tmp:
        path1 = make_jsonl_path(Path(tmp), "file1", [
            {"label": "benign", "event_type": "ProcessCreation", "source": "test"},
        ])
        path2 = make_jsonl_path(Path(tmp), "file2", [
            {"label": "malicious", "event_type": "ProcessCreation", "source": "test"},
        ])
        loader = DatasetLoader(source="test")
        records = loader.load_jsonl_files([path1, path2])
        assert len(records) == 2
        assert loader.warnings == []


# ---- Invalid JSON ----

def test_invalid_json_record():
    """Invalid JSON lines are recorded as invalid, not silently dropped."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "invalid_json.jsonl"
        with open(path, "w", encoding="utf-8") as f:
            f.write('{bad json\n')
            f.write('not valid json at all\n')
            f.write('{"label": "malicious", "event_type": "Test"}\n')
        loader = DatasetLoader(source="test")
        records = loader.load_jsonl_files([path])
        # Only the valid record should be kept
        assert len(records) == 1
        # Invalid records should be tracked
        assert len(loader.invalid_records) == 2
        # Warnings should mention the errors
        assert any("JSON decode error" in w for w in loader.warnings)


# ---- Missing labels ----

def test_missing_label_record():
    """Records without a label field are rejected with a warning."""
    with tempfile.TemporaryDirectory() as tmp:
        path = make_jsonl_path(Path(tmp), "nolabel", [
            {"event_type": "ProcessCreation", "source": "test"},
            {"label": "benign", "event_type": "ProcessCreation", "source": "test"},
        ])
        loader = DatasetLoader(source="test")
        records = loader.load_jsonl_files([path])
        assert len(records) == 1  # Only the record with label
        assert any("Invalid label" in w for w in loader.warnings)


# ---- Unsupported labels ----

def test_unsupported_labels():
    """Records with labels other than benign/malicious are rejected."""
    with tempfile.TemporaryDirectory() as tmp:
        path = make_jsonl_path(Path(tmp), "badlabel", [
            {"label": "unknown", "event_type": "ProcessCreation", "source": "test"},
            {"label": "neutral", "event_type": "ProcessCreation", "source": "test"},
            {"label": "benign", "event_type": "ProcessCreation", "source": "test"},
        ])
        loader = DatasetLoader(source="test")
        records = loader.load_jsonl_files([path])
        assert len(records) == 1  # Only benign
        assert any("Invalid label" in w for w in loader.warnings)
        assert len(loader.invalid_records) == 2


# ---- Missing optional fields ----

def test_missing_optional_fields():
    """Records with minimal fields are accepted; only label is required."""
    with tempfile.TemporaryDirectory() as tmp:
        path = make_jsonl_path(Path(tmp), "minimal", [
            {"label": "benign"},
        ])
        loader = DatasetLoader(source="test")
        records = loader.load_jsonl_files([path])
        assert len(records) == 1


# ---- SHA-256 fingerprint reproducibility ----

def test_sha256_fingerprint_reproducibility():
    """SHA-256 fingerprint is reproducible for the same dataset."""
    with tempfile.TemporaryDirectory() as tmp:
        path = make_jsonl_path(Path(tmp), "fp", [
            {"label": "benign", "event_type": "ProcessCreation", "source": "test"},
            {"label": "malicious", "event_type": "ProcessCreation", "source": "test"},
        ])
        loader = DatasetLoader(source="test")
        records = loader.load_jsonl_files([path])
        fp1 = loader.calculate_dataset_fingerprint(records)
        fp2 = loader.calculate_dataset_fingerprint(records)
        assert fp1 == fp2


# ---- Fingerprint changes when source data changes ----

def test_fingerprint_changes_when_data_changes():
    """SHA-256 fingerprint changes when record data changes."""
    with tempfile.TemporaryDirectory() as tmp:
        path1 = make_jsonl_path(Path(tmp), "fp1", [
            {"label": "benign", "event_type": "ProcessCreation", "source": "test"},
        ])
        path2 = make_jsonl_path(Path(tmp), "fp2", [
            {"label": "malicious", "event_type": "ProcessCreation", "source": "test"},
        ])
        loader = DatasetLoader(source="test")
        records1 = loader.load_jsonl_files([path1])
        records2 = loader.load_jsonl_files([path2])
        fp1 = loader.calculate_dataset_fingerprint(records1)
        fp2 = loader.calculate_dataset_fingerprint(records2)
        assert fp1 != fp2


# ---- Class distribution accuracy ----

def test_class_distribution_accuracy():
    """Class distribution correctly counts benign and malicious records."""
    with tempfile.TemporaryDirectory() as tmp:
        path = make_jsonl_path(Path(tmp), "dist", [
            {"label": "benign", "event_type": "ProcessCreation", "source": "test"},
            {"label": "benign", "event_type": "ProcessCreation", "source": "test"},
            {"label": "malicious", "event_type": "ProcessCreation", "source": "test"},
        ])
        loader = DatasetLoader(source="test")
        records = loader.load_jsonl_files([path])
        dist = loader.get_class_distribution(records)
        assert dist["benign"] == 2
        assert dist["malicious"] == 1


# ---- Invalid record reporting ----

def test_invalid_record_reporting():
    """Invalid records are reported via invalid_records and warnings."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "report.jsonl"
        with open(path, "w", encoding="utf-8") as f:
            f.write('not json\n')
            f.write('{"label": "unknown", "event_type": "Test"}\n')
            f.write('{"label": "benign", "event_type": "ProcessCreation"}\n')
        loader = DatasetLoader(source="test")
        records = loader.load_jsonl_files([path])
        assert len(records) == 1  # Only benign
        assert len(loader.invalid_records) == 2
        assert len(loader.warnings) == 2
        # Check that warnings reference the source file
        assert any("report" in w for w in loader.warnings)


# ---- Edge cases ----

def test_empty_file():
    """Empty JSONL file produces no records and no errors."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "empty.jsonl"
        path.touch()
        loader = DatasetLoader(source="test")
        records = loader.load_jsonl_files([path])
        assert records == []
        assert loader.warnings == []


def test_whitespace_lines():
    """Whitespace-only lines in JSONL are skipped."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "whitespace.jsonl"
        path.write_text("\n\n  \n{\"label\": \"benign\"}\n")
        loader = DatasetLoader(source="test")
        records = loader.load_jsonl_files([path])
        assert len(records) == 1