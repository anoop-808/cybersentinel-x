# 08 — Risk Scoring and Explainability

## Separate three concepts

1. **Model probability/score:** the ML model's output, with calibration assumptions documented.
2. **Rule score/evidence:** deterministic rules that matched and their rule-level weights/severity.
3. **Final risk score:** the fusion layer's assessment after combining model and rule evidence, optionally including sequence context.

Do not conflate Windows event severity (Information/Warning/Error) with cybersecurity risk.

## Risk score design

- Centralize scoring in one module (the current project reports `backend/app/detection/scoring.py`).
- Define score range and severity thresholds in one configuration.
- Keep component scores separately for analysis.
- Clamp outputs to the published range.
- Document missing-data behavior.
- Avoid repeatedly adding the same indicator across duplicate events.
- Allow sequence-level risk to be distinct from event-level risk.
- Version scoring logic so experiment results can be reproduced.

The score is an analyst prioritization aid, not a probability of compromise unless statistically calibrated and validated as such.

## Explanation record

For every alert store/display:

- Which event(s) contributed.
- Which rule IDs matched.
- Which feature values/indicators were used.
- ML prediction and model version, if present.
- Local model explanation where implemented.
- Fusion/risk calculation components.
- ATT&CK candidates and supporting evidence.
- Any missing fields or uncertainty.

## Explanation language

Prefer:

- “Encoded-command indicator was present in the command-line field.”
- “The process was followed by a network event linked by ProcessGuid.”
- “The registry path matched a known Run-key persistence location.”

Avoid:

- “Malware confirmed” from one command-line substring.
- “XAI proved the attack” when only a rule hit was used.
- “85% chance of malware” unless that value is calibrated and validated as a probability.

## Test cases

- Benign PowerShell administration should not automatically become high risk.
- A command-line field missing from Event 4688 should not cause a crash or be interpreted as safe.
- Duplicate events should not inflate risk.
- A rule-only alert must clearly say it is rule-derived.
- An ML-only alert must show model version and feature context.
- A hybrid alert must expose both source contributions.
