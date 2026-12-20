# 04 — Data Model and Normalization

## Why normalization matters

Windows Security, PowerShell and Sysmon records have different providers, event IDs, XML fields and message formats. Detection and correlation should consume a stable internal event shape rather than provider-specific message text alone.

## Canonical event fields

The current project already uses or expects fields similar to:

| Field | Meaning |
|---|---|
| `id` | Internal database primary key |
| `event_id` | Source event identifier or source record ID; do not confuse with DB `id` |
| `timestamp` | Event time in UTC, timezone-aware |
| `source` | Logical source label such as Security, PowerShell or Sysmon |
| `channel` | Exact Windows channel name |
| `provider` | Event provider name |
| `computer` | Host/computer name |
| `user_name` | Subject/target identity where available |
| `event_type` | Normalized event category/name |
| `process_name` | Process image/name |
| `command_line` | Process/script command line, if available |
| `parent_process` | Parent process name/image, if available |
| `process_id` | PID, preserve original representation and normalized value if needed |
| `process_guid` | Sysmon ProcessGuid when available |
| `parent_process_guid` | Sysmon ParentProcessGuid when available |
| `logon_id` | Logon/session identifier when available |
| `registry_path` | Registry key/value path, if present |
| `destination_ip` | Remote address, if present |
| `destination_port` | Remote port, if present |
| `protocol` | Transport/application protocol, if present |
| `image_hash` | File hash if source provides it |
| `record_id` | Windows EventRecordID, for source-level deduplication |
| `severity` | Provider level or normalized severity; do not treat it as threat score |
| `raw_data` | Original structured source payload/XML preserved as JSON/text |

Not every source supplies every field. Use nullable/optional values. Never invent missing values.

## Normalization rules

- Parse timestamps into timezone-aware UTC values; preserve original timestamp in raw data.
- Preserve exact source channel and provider.
- Keep Windows Event ID, EventRecordID and internal DB ID distinct.
- Normalize hexadecimal PIDs carefully and preserve raw values for traceability.
- Normalize process paths without losing the original image string.
- Parse EventData named fields from XML when possible; use message parsing only as a documented fallback.
- Keep raw payload for later parser improvements and auditability.
- Track parser/normalization version on imported batches if feasible.
- Validate required fields; reject or quarantine invalid records with a reason rather than crashing the whole batch.

## Deduplication

A possible idempotency key is a hash of `(computer, channel, provider, record_id)` when record ID exists. If it does not, use a carefully documented fallback key such as `(computer, source, event_id, timestamp, raw_payload_hash)`. Do not deduplicate solely on Event ID because many events share it.

## Batch import result

The endpoint should return a clear summary such as:

```json
{
  "accepted": 120,
  "rejected": 2,
  "duplicates": 4,
  "alerts_generated": 14,
  "incidents_created": 3,
  "warnings": ["Sysmon channel was unavailable on the source host"]
}
```

Numbers above are illustrative, not project results. Actual response property names must match the implemented API and frontend type definitions.

## Privacy and sensitivity

Command lines can contain tokens, passwords, file paths or personal information. Restrict access to raw event data, sanitize examples used in reports, and do not commit actual exports to Git without permission. Microsoft documents that process-creation command-line capture can expose arguments to users who can read the Security log; see the reference list.
