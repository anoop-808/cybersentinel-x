# Windows collection profile

The PowerShell exporter collects Security, System, Windows PowerShell, PowerShell Operational, and optional Sysmon Operational logs. Sysmon is most useful with process creation, network connection, registry, and file creation events enabled. Collection should be tested in an isolated lab and tuned for volume; CyberSentinel-X does not install or configure Sysmon.

EVTX files can be uploaded directly through Event Explorer. Original XML and provider fields are retained in `raw_data` after normalization.

## Genuine Windows validation

On an isolated Windows test host, run `scripts/export_windows_events.ps1`, copy the resulting JSON to the application host, and ingest it through Event Explorer. For native validation, copy a small `.evtx` export from Event Viewer or `wevtutil epl <LogName> <Output.evtx>`, then upload it through the same control. Compare accepted counts, timestamps, provider/channel fields, record identifiers, and preserved raw XML. No genuine Windows EVTX fixture is included in this repository, so CI does not claim real-telemetry validation.
