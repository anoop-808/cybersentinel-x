# 09 — Event Correlation

## Goal

Correlation turns separate telemetry records into a candidate incident with traceable links. It must not group events merely because they occur close together.

## Correlation signals

Use several of the following, depending on availability:

- Host/computer identity.
- User or security principal.
- ProcessGuid (preferred when Sysmon supplies it).
- PID plus process start/end context and host/time bounds.
- ParentProcessGuid or parent process image/PID.
- Logon ID/session.
- File path/hash.
- Network destination/process relationship.
- Registry path and process relationship.
- Time-window proximity.
- Shared behavior chain/rule context.

PID values are reused. Do not correlate on PID alone across long periods or different hosts. A process GUID is a stronger identifier when available.

## Correlation strategy

Start with a transparent deterministic graph or grouping strategy:

1. Create event nodes.
2. Add typed evidence links (same ProcessGuid, parent-child, same LogonId, same host/user within bounded window, file/network relation).
3. Assign weights/reasons to links.
4. Group connected suspicious events using documented thresholds and time bounds.
5. Create incident candidates with contributing event IDs and link evidence.
6. Keep ambiguous links visible for analyst review.

## Incident record

An incident should contain:

- Stable incident ID/code.
- Title and summary derived from evidence.
- Affected hosts and users.
- Event and alert IDs.
- Start/end time.
- Maximum/aggregate risk with documented formula.
- ATT&CK techniques and supporting event IDs.
- Correlation explanation: why each event is linked.
- Status and analyst notes.

## Evaluation

Build ground-truth incident groups for controlled scenarios. Compare predicted groups to ground truth with a documented matching rule. Report incident-level precision/recall or pairwise linkage precision/recall, plus timeline completeness and false merges/splits. Explain the matching threshold. Do not claim “correlation accuracy” without defining the unit and ground truth.

## Tests

- Same process chain on same host should correlate.
- Same PID on two hosts must not correlate.
- Same PID reused far apart in time should not automatically correlate.
- Different users should not be merged solely on time proximity.
- Missing optional IDs should degrade gracefully.
- Benign noisy events should not be merged into a malicious incident without supporting evidence.
