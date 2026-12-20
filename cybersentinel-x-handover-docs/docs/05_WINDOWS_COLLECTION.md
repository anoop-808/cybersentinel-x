# 05 — Windows Event Log Collection

## Agreed collection mode

Initial scope is **batch collection**:

```text
Windows endpoint -> PowerShell Get-WinEvent -> JSON export -> manual upload -> FastAPI
```

No resident agent, scheduled background uploader or streaming service is required for the first research version. This keeps collection auditable and allows exported records to be inspected before ingestion.

## Candidate channels

- `Security`
- `System`
- `Windows PowerShell` (legacy/classic channel where present)
- `Microsoft-Windows-PowerShell/Operational`
- `Microsoft-Windows-Sysmon/Operational` (optional; only if Sysmon is installed and configured)

The collector should list/check channel availability, collect a bounded and configurable time range or event count, report access errors per channel, and continue when an optional channel is missing.

## High-value event examples

| Source | Example | Use |
|---|---|---|
| Security | 4688 | Process creation; command line only when policy is configured |
| Security | 4624 | Successful logon context |
| PowerShell Operational | 4104 | Script block logging when enabled |
| Sysmon | 1 | Process creation and command line/process GUID |
| Sysmon | 3 | Network connection |
| Sysmon | 11 | File create |
| Sysmon | 12–14 | Registry object/value events |

These IDs are examples, not a universal guarantee that every machine records them. Audit policy, PowerShell logging policy, Sysmon installation/configuration, retention and permissions affect availability.

## Collector responsibilities

The PowerShell script should:

1. Verify it runs on Windows and report PowerShell version.
2. Accept configurable channels, time range or max event count, and output path.
3. Check each channel before querying.
4. use `Get-WinEvent` with bounded queries; avoid reading unbounded logs.
5. Capture `ToXml()` output and extract `System` plus named `EventData` fields.
6. Preserve provider, channel, EventID, EventRecordID, computer, timestamp and user/SID details when available.
7. Normalize known process/network/registry fields while keeping raw XML or structured raw fields.
8. Report counts by channel, failures, skipped channels and output file location.
9. Never execute collected commands or event payloads.

## Required Windows configuration notes

- Reading Security logs may require an elevated session or suitable event-log permissions.
- Security Event 4688 is produced when process creation auditing is enabled. The command-line field requires the corresponding “Include command line in process creation events” policy; by default it may be empty.
- PowerShell Script Block Logging must be configured to obtain useful 4104 events.
- Sysmon is optional and must be installed/configured separately. Its process GUIDs are valuable for correlating events when PIDs are reused.
- Enabling detailed command-line logging can capture sensitive data. Use a dedicated lab account and sanitize exports.

## Safe operating procedure

1. Use a dedicated Windows test VM or authorized lab endpoint.
2. Configure required audit/logging policy using the organization's/guide's approved process.
3. Generate benign test events or use an approved controlled test scenario.
4. Export a bounded sample.
5. inspect/sanitize the export.
6. Transfer it to the CyberSentinel-X host.
7. Import it through Event Explorer.
8. Verify source/channel counts and normalization warnings.

Do not use a student's personal daily-use machine as an uncontrolled experiment target. Do not execute real malware.

## References

- Microsoft `Get-WinEvent`: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent
- Microsoft Sysmon: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- Microsoft Sysmon event interpretation: https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/read-tune-sysmon-events
- Microsoft Event 4688: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688
- Process command-line policy: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-auditsettings
- PowerShell logging: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows
