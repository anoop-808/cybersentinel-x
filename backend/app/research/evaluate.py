"""Reproducible labelled-event evaluation; it reports no metrics without labels."""
from __future__ import annotations

import argparse
import hashlib
import json
import random
from pathlib import Path
from typing import Any

from app.detection.engine import DetectionEngine
from app.detection.ml_model import BaselineNBClassifier
from app.detection.scoring import calculate_risk


def event_text(event: dict[str, Any]) -> str:
    return " ".join(str(event.get(key, "")) for key in ("event_type", "process_name", "command_line", "parent_process", "registry_path", "destination_ip", "raw_data")).lower()


def evaluate(records: list[dict[str, Any]], test_ratio: float = 0.25, seed: int = 7) -> dict[str, Any]:
    labelled = [record for record in records if str(record.get("label", "")).lower() in {"benign", "malicious"}]
    if len(labelled) < 2 or {str(x["label"]).lower() for x in labelled} != {"benign", "malicious"}:
        raise ValueError("Evaluation requires at least one benign and one malicious labelled record")
    rng = random.Random(seed)
    rng.shuffle(labelled)
    split = max(1, min(len(labelled) - 1, round(len(labelled) * (1 - test_ratio))))
    training, testing = labelled[:split], labelled[split:]
    model = BaselineNBClassifier([(str(item["label"]).lower(), event_text(item)) for item in training])
    detector = DetectionEngine(model)
    predictions = {"rule_only": [], "ml_only": [], "hybrid": []}
    actual = []
    for item in testing:
        result = detector.analyze(item)
        actual.append(str(item["label"]).lower())
        predictions["rule_only"].append("malicious" if result["rule_score"] >= 45 else "benign")
        predictions["ml_only"].append("malicious" if result["ml_score"] >= 45 else "benign")
        predictions["hybrid"].append("malicious" if calculate_risk(result["rule_score"], result["ml_score"]) >= 45 else "benign")
    return {"seed": seed, "training_records": len(training), "test_records": len(testing), "metrics": {name: metrics(actual, values) for name, values in predictions.items()}}


def metrics(actual: list[str], predicted: list[str]) -> dict[str, float | int]:
    tp = sum(a == p == "malicious" for a, p in zip(actual, predicted))
    tn = sum(a == p == "benign" for a, p in zip(actual, predicted))
    fp = sum(a == "benign" and p == "malicious" for a, p in zip(actual, predicted))
    fn = sum(a == "malicious" and p == "benign" for a, p in zip(actual, predicted))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "tn": tn, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0, "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0}


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate CyberSentinel-X on labelled JSON events")
    parser.add_argument("input", type=Path)
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args()
    raw = args.input.read_bytes()
    records = json.loads(raw.decode("utf-8"))
    report = {"input": str(args.input), "sha256": hashlib.sha256(raw).hexdigest(), "method": "deterministic shuffled holdout", **evaluate(records, seed=args.seed)}
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
