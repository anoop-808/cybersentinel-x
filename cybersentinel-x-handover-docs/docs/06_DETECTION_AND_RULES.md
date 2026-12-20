# 06 — Behavioral Detection and Rules

## Purpose

The rule engine should detect observable behaviors in normalized event records. It must not treat a single tool name (for example, `powershell.exe`) as sufficient proof of malware. Detection should combine relevant features and preserve evidence for analysts.

## Rule structure

Each rule should have:

- Stable rule ID and version.
- Human-readable name and description.
- Severity/weight and optional tags.
- Required data fields.
- Match conditions.
- Exclusion/allow-list conditions where justified.
- Evidence fields extracted from the matched event(s).
- MITRE candidates, not unconditional technique claims.
- Unit tests with positive, negative and boundary examples.

A rule result should explain what matched, on which event(s), and what evidence supported the match.

## Initial behavior families

1. PowerShell execution with suspicious parameters or content.
2. Encoded or obfuscated script execution, interpreted in context.
3. A scripting process initiating a transfer, followed by a file creation event.
4. Startup persistence via relevant Run/RunOnce registry locations.
5. Unusual parent-child process relationships.
6. Network activity from a process where context is unusual or suspicious.
7. Multiple related indicators appearing in a short, configurable sequence.

## Avoid weak rules

Bad rule: `if "powershell" in command_line: malicious`.

Better rule: combine the actual process image, parent process, decoded/parsed arguments where safely possible, command indicators, source event type and corroborating follow-on events. Treat encoded commands as an indicator requiring analysis, not definitive proof.

Do not decode and execute content. If decoding is implemented for analysis, keep it offline, bounded, and store the original argument and decoded evidence separately.

## Output contract

A detector should return structured data, for example:

```json
{
  "detector": "rule",
  "rule_id": "WIN-PS-ENC-001",
  "matched": true,
  "severity": "HIGH",
  "evidence": [
    {"field": "command_line", "summary": "Encoded command switch observed"}
  ],
  "mitre_candidates": ["T1059.001"]
}
```

Example only. Keep actual response types consistent with the backend.

## Rule validation

For each rule maintain:

- Positive fixture: expected to match.
- Negative fixture: similar benign event expected not to match.
- Missing-field fixture: should fail gracefully.
- Boundary fixture: validates case, path, timestamp and event-provider variants.

Measure per-rule true positives/false positives on labeled evaluation data. Track rule version so results can be reproduced.
