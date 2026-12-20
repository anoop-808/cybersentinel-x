# 07 — Hybrid Machine-Learning Design

## Agreed direction

ML is a first-class component, but it is not the only detector. Maintain independent rule and ML outputs so experiments can compare:

- Rule-only baseline.
- ML-only baseline.
- Hybrid fusion.

Do not blend the three outputs into one opaque score before evaluation.

## Recommended pipeline

1. Define the prediction unit: individual event or a time-window/sequence. Do not mix these without documenting it.
2. Select a documented labeled dataset with Windows event telemetry relevant to the research questions.
3. Document source, license/terms, fields, labels, class distribution and known biases.
4. Clean/normalize fields and deduplicate.
5. Engineer features from normalized event data.
6. Split data into train, validation and test partitions before model tuning.
7. Fit preprocessing and model only on training data.
8. Tune thresholds/hyperparameters on validation data.
9. Evaluate once on a held-out test set.
10. Save model version, feature schema, preprocessing version, dataset fingerprint and evaluation metadata.

## Candidate feature groups

- Event/provider/channel type.
- Process image and normalized parent image.
- Parent-child relationship category.
- Command-line indicators (not raw secrets).
- Encoded/obfuscation indicators.
- Registry path category.
- Destination address type/port/protocol where available.
- Process GUID/PID relationship.
- Event frequency within a defined time window.
- Related-event count and temporal gaps.

Avoid using fields that leak the label or encode the attack scenario name. Review features for privacy and stability.

## Candidate algorithms

Start with interpretable tabular baselines such as Logistic Regression and Random Forest. Consider gradient boosting only after validating dataset suitability and computational cost. A simple baseline is useful, but a hand-written lexical heuristic should not be presented as a trained model.

## Model interface

The application should depend on a small interface such as:

- `fit(training_data)` in offline training code only.
- `predict(features)` for class prediction.
- `predict_proba(features)` where supported.
- `metadata()` for model version and feature schema.

The API request path should load a saved model artifact and perform inference; it should not train a model on startup or when an event is imported.

## Leakage controls

- Split by host, capture session, campaign or time group when repeated events from the same scenario could appear across partitions.
- Do not let near-duplicate events from one attack chain appear in both train and test.
- Fit scalers/encoders only on training data.
- Do not select features based on test-set outcomes.
- Keep a locked final test set.

## Hybrid fusion

A simple, auditable first fusion method may combine calibrated model probability and a bounded rule score. Document normalization, weights, thresholds and rationale. Do not sum arbitrary scores without checking scale/calibration. Keep rule score, ML score, fused score and final severity separately visible in the evidence record.

## Explainability

- Rule explanation: matched conditions and observed values.
- ML explanation: model feature contribution/importance appropriate to the model and method.
- Hybrid explanation: clearly distinguish rule evidence from ML contribution and fusion logic.

Do not describe global feature importance as a faithful per-event explanation. Use a suitable local explanation method for individual predictions where supported.

## Evaluation outputs

Report confusion matrix, precision, recall, F1-score and per-class support. With class imbalance, include precision-recall analysis and describe the operating threshold. Scikit-learn documents the standard metrics and their interpretation: https://scikit-learn.org/stable/modules/model_evaluation.html

Never claim an ML accuracy or F1 score until it is computed on a valid labeled test set.
