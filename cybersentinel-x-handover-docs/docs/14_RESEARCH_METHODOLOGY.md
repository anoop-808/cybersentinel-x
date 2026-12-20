# 14 — Research Methodology and Evaluation Plan

## Research objective

Evaluate whether a hybrid rules-plus-ML approach, applied to normalized Windows event telemetry, improves suspicious-behavior classification and incident reconstruction compared with rule-only and ML-only baselines.

## Dataset protocol

Do not choose a dataset solely because it is available. Assess:

- Is it Windows event/log telemetry rather than only binaries, network flows or labels unrelated to the system?
- Are raw fields and timestamps available?
- Are labels documented and meaningful at the event or sequence level?
- Are benign and suspicious classes represented?
- Is its license/usage permission suitable for academic research?
- Can the dataset be split without scenario/host leakage?
- Does it represent the behaviors CyberSentinel-X claims to detect?

Use one or more data sources with clear provenance. Possible research data may include a documented public event-log dataset and/or controlled, benign lab traces collected from a Windows VM. Decide only after reviewing the actual data and permissions. Record dataset version, date, hashes, label mapping and exclusions.

## Ground truth

Define labels before training. State whether labels apply to individual events, time windows, processes or attack scenarios. For controlled scenarios, record the exact test procedure and expected event sequence. Have labels reviewed where possible. Ambiguous records should be marked unknown or excluded under a documented rule, not silently assigned a class.

## Experimental comparison

Run the same preprocessing and test split for:

1. Rule-only detector.
2. ML-only detector.
3. Hybrid rule + ML detector.

Do not compare systems on different data splits or differently filtered samples.

## Data split

Use train/validation/test partitions. Where records share a host, capture session or attack scenario, split by group or time so near-duplicate events from the same sequence do not leak into both training and test. Keep a final held-out test partition untouched during tuning.

## Classification metrics

Report:

- Confusion matrix (TP, FP, TN, FN).
- Precision.
- Recall.
- F1-score.
- Per-class support and class distribution.
- Precision-recall curve or average precision when appropriate for class imbalance.
- Threshold selection method.

Define metric formulas and positive class. Include macro/weighted averages where appropriate. Accuracy alone may conceal poor detection of a minority malicious class.

## Correlation evaluation

Define what counts as a correct incident. Possible measures:

- Incident-level precision and recall against annotated incident groups.
- Pairwise event-link precision/recall.
- False merges (unrelated events grouped together).
- False splits (one ground-truth incident split into several groups).
- Timeline completeness/order for known scenario events.

State the matching rule and time tolerance before calculating metrics.

## ATT&CK mapping evaluation

Create a reviewed reference mapping for the labeled scenarios. Report technique-level precision/recall or coverage only when a defensible ground-truth mapping exists. Record the ATT&CK version/access date. Review false-positive mappings, not just the count of techniques displayed.

## Explainability evaluation

A possible small analyst review can assess whether explanations:

- identify the triggering evidence;
- agree with the rule/model behavior;
- are understandable;
- distinguish facts from inference;
- avoid claiming certainty beyond the data.

Document participant count, procedure, questions and limitations. Do not claim that explainability improves analyst performance without a measured study.

## Performance evaluation

Measure with a repeatable script:

- Import/normalization time.
- Detection inference time per event and per batch.
- Correlation time per batch.
- End-to-end ingestion-to-alert latency.
- Throughput (events/second).

Report hardware/software environment, dataset size, warm/cold state and repeated-run summaries (for example median and percentile latency).

## Reproducibility checklist

- Dataset citation/license/hash.
- Preprocessing version.
- Feature list and schema version.
- Train/validation/test split IDs or seed.
- Model algorithm and hyperparameters.
- Rule set version.
- Fusion weights/thresholds.
- ATT&CK version/access date.
- Software commit hash.
- Environment and hardware.
- Exact command to reproduce metrics.

## Research integrity

Do not report invented metrics, sample counts, malware infection outcomes, false-positive rates or benchmark improvements. Separate synthetic demo results from real dataset experiments. Record negative results and limitations.

## Useful metrics references

- scikit-learn model evaluation: https://scikit-learn.org/stable/modules/model_evaluation.html
- Confusion matrix: https://scikit-learn.org/stable/modules/generated/sklearn.metrics.confusion_matrix.html
