# 11 — Incident Investigation and Reporting

## Analyst workflow

1. Open an alert from the alert queue.
2. Review rule evidence, model output and fused risk.
3. Pivot to the contributing source events.
4. Inspect host, user, process, logon and network context.
5. Review correlation links and any ambiguous relationships.
6. Read the chronological timeline.
7. Review ATT&CK techniques and the evidence supporting each mapping.
8. Add analyst notes and set investigation status.
9. Generate a report containing facts, evidence, interpretations and limitations separately.

## Report structure

A forensic/investigation report should include:

- Report ID, generation time and application version.
- Incident ID and status.
- Scope and data source(s).
- Affected host/user identifiers, sanitized as needed.
- Executive summary.
- Event timeline with source identifiers.
- Detection results and rule/model versions.
- Risk-score components and rationale.
- Correlation links and rationale.
- ATT&CK mappings with evidence.
- Analyst assessment and uncertainty.
- Data gaps and collection limitations.
- Appendix containing selected source event fields or hashes.

## Evidence integrity

- Preserve original exports in a controlled evidence directory, not in Git.
- Compute a SHA-256 hash of each imported file and store the hash, file name, size and import time.
- Keep raw event payload and normalized form linked.
- Record parser/rule/model versions used for the analysis.
- Do not modify the original file after computing its hash.
- Redact secrets and personal data in shared reports.

## Report language

Separate facts (“Event 4688 recorded process X at time Y”) from interpretation (“the sequence is consistent with behavior mapped to technique Z”). Do not claim malware confirmation if the available telemetry only supports suspicious behavior.
