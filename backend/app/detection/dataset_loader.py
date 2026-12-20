"""Dataset loader for labelled Windows event records in JSONL format.

Provides:
- JSONL file reading with source/scenario preservation
- Label validation (benign/malicious only)
- SHA-256 dataset fingerprints
- Record provenance tracking
- Controlled rejection of invalid records (not silent discard)
"""

from __future__ import annotations

import hashlib
import json
import random
from pathlib import Path
from typing import Any

from app.detection.ml_model import BaselineNBClassifier

# Allowed label values
VALID_LABELS = {"benign", "malicious"}

# Default train/test split ratio
DEFAULT_TEST_RATIO = 0.30

# Fixed seed for reproducible splits
DEFAULT_SEED = 42


class InvalidRecordError(ValueError):
    """Raised when a record fails validation."""

    def __init__(self, record: dict[str, Any], message: str):
        self.record = record
        self.message = message
        super().__init__(f"Invalid record: {message}")


class DatasetLoader:
    """Load and validate labelled event records from JSONL files."""

    def __init__(self, source: str = "unknown", seed: int = DEFAULT_SEED) -> None:
        self.source = source
        self.seed = seed
        self.records: list[dict[str, Any]] = []
        self.invalid_records: list[dict[str, Any]] = []
        self.warnings: list[str] = []

    def load_jsonl_files(self, file_paths: list[Path]) -> list[dict[str, Any]]:
        """Load multiple JSONL files.

        Each line should be a JSON object with at minimum:
        - A "label" field (benign or malicious)
        - Normalized Windows event fields

        Returns list of valid records.
        """
        self.records = []
        self.invalid_records = []
        self.warnings = []

        for path in file_paths:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    for line_num, line in enumerate(f, start=1):
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            record = json.loads(line)
                        except json.JSONDecodeError as exc:
                            self.warnings.append(
                                f"{path.name}:{line_num} - JSON decode error: {exc}"
                            )
                            self.invalid_records.append(
                                {"source": str(path), "line": line_num, "reason": "JSON decode error"}
                            )
                            continue

                        # Validate label
                        label = record.get("label", "").strip().lower()
                        if label not in VALID_LABELS:
                            self.warnings.append(
                                f"{path.name}:{line_num} - Invalid label: {label!r}"
                            )
                            self.invalid_records.append(
                                {"source": str(path), "line": line_num, "reason": f"Invalid label: {label!r}"}
                            )
                            continue

                        # Attach source provenance
                        record["_source"] = self.source
                        record["_dataset_fingerprint"] = None  # will be set later
                        self.records.append(record)

            except FileNotFoundError:
                self.warnings.append(f"File not found: {path}")
            except Exception as exc:
                self.warnings.append(f"Error reading {path}: {exc}")

        return self.records

    def calculate_dataset_fingerprint(self, records: list[dict[str, Any]]) -> str:
        """Calculate SHA-256 fingerprint of a dataset.

        Hashes the sorted canonical representation of all records.
        Used to detect dataset changes between runs.
        """
        canonical_parts: list[str] = []
        for record in sorted(records, key=lambda r: json.dumps(r, sort_keys=True)):
            canonical_parts.append(json.dumps(record, sort_keys=True, separators=(",", ":")))
        combined = "|".join(canonical_parts)
        return hashlib.sha256(combined.encode("utf-8")).hexdigest()

    def get_class_distribution(self, records: list[dict[str, Any]]) -> dict[str, int]:
        """Return counts of benign and malicious records."""
        benign = sum(1 for r in records if str(r.get("label", "")).lower() == "benign")
        malicious = sum(1 for r in records if str(r.get("label", "")).lower() == "malicious")
        return {"benign": benign, "malicious": malicious}

    def train_test_split_by_scenario(
        self, records: list[dict[str, Any]], test_ratio: float = DEFAULT_TEST_RATIO, seed: int = DEFAULT_SEED
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Split records into train/test sets, grouping by scenario ID.

        Prevents leakage between related attack scenarios.
        If scenario_id is not available, falls back to random split.

        Returns (training_set, test_set).
        """
        from collections import defaultdict

        # Group records by scenario_id
        scenario_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        no_scenario: list[dict[str, Any]] = []

        for record in records:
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

        return training, test

    def get_summary(self) -> dict[str, Any]:
        """Return a summary of loading results."""
        return {
            "total_records": len(self.records),
            "valid_records": len(self.records),
            "invalid_records": len(self.invalid_records),
            "warnings": list(self.warnings),
            "class_distribution": self.get_class_distribution(self.records),
        }

    def audit(self, records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        """Describe labelled-data fitness without assigning labels to unknown telemetry."""
        items = records if records is not None else self.records
        canonical = [json.dumps({k: v for k, v in item.items() if k not in {"_source", "_dataset_fingerprint"}}, sort_keys=True, separators=(",", ":"), default=str) for item in items]
        labels = {label: sum(str(item.get("label", "")).strip().lower() == label for item in items) for label in VALID_LABELS}
        return {
            "total_records": len(items),
            "confirmed_benign": labels["benign"],
            "confirmed_malicious": labels["malicious"],
            "unknown_or_unlabelled": len(items) - sum(labels.values()),
            "class_distribution": labels,
            "scenario_distribution": {str(item.get("scenario_id", "<missing>")): sum(str(other.get("scenario_id", "<missing>")) == str(item.get("scenario_id", "<missing>")) for other in items) for item in items},
            "duplicate_count": len(canonical) - len(set(canonical)),
            "missing_usable_features": sum(not extractable(item) for item in items),
            "source_provenance": sorted({str(item.get("_source", item.get("source", item.get("provider", "unknown")))) for item in items}),
        }


def extractable(record: dict[str, Any]) -> bool:
    return any(record.get(field) not in (None, "") for field in ("source", "channel", "event_type", "event_id", "process_name", "parent_process", "command_line", "destination_ip", "destination_port"))
