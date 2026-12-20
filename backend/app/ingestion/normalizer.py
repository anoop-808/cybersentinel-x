from datetime import datetime, timezone
import json
from typing import Any


def normalize_record(record: dict[str, Any], index: int = 1) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("Each event must be a JSON object")

    def pick(*keys: str, default: Any = "") -> Any:
        for key in keys:
            value = record.get(key)
            if value not in (None, ""):
                return value
        return default

    timestamp = pick("timestamp", "TimeCreated", "UtcTime", "time", default=datetime.now(timezone.utc).isoformat())
    if isinstance(timestamp, (int, float)):
        timestamp = datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()
    try:
        parsed = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid timestamp at record {index}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    raw = pick("raw_data", "RawData", "raw_message", "Message", default=record)
    if not isinstance(raw, (dict, list, str, int, float, bool)) and raw is not None:
        raw = str(raw)
    evidence = raw
    if isinstance(evidence, str):
        try:
            evidence = json.loads(evidence)
        except json.JSONDecodeError:
            evidence = {}
    event_data = record.get("EventData") or record.get("event_data")
    if not isinstance(event_data, dict) and isinstance(evidence, dict):
        event_data = evidence.get("EventData") or evidence.get("event_data")
    if not isinstance(event_data, dict):
        event_data = {}

    provider = str(pick("provider", "ProviderName", "Provider", "source", default="Windows"))
    channel = str(pick("channel", "Channel", default=""))
    record_id = str(pick("record_id", "RecordId", "EventRecordID", default=""))
    if isinstance(evidence, dict):
        system = evidence.get("system") if isinstance(evidence.get("system"), dict) else {}
        channel = channel or str(evidence.get("channel") or system.get("Channel") or "")
        record_id = record_id or str(evidence.get("record_id") or system.get("EventRecordID") or "")
    event_id = str(pick("event_id", "event_id_raw", "EventId", "Id", default=f"IMP-{index:04d}"))
    raw_for_storage = evidence if isinstance(evidence, dict) else raw
    if isinstance(raw_for_storage, dict):
        raw_for_storage = dict(raw_for_storage)
        if channel and "channel" not in raw_for_storage:
            raw_for_storage["channel"] = channel
        if event_data and "EventData" not in raw_for_storage and "event_data" not in raw_for_storage:
            raw_for_storage["EventData"] = event_data
    normalized = {
        "event_id": event_id,
        "timestamp": parsed,
        "source": provider,
        "channel": channel,
        "record_id": record_id,
        "event_type": str(pick("event_type", "EventType", "Type", "EventName", "LevelDisplayName", default="Unknown Event")),
        "computer": str(pick("computer", "MachineName", default="ImportedHost")),
        "user_name": str(pick("user_name", "User", "AccountName", default="UNKNOWN")),
        "process_name": str(pick("process_name", "ProcessName", "Image", "NewProcessName", default="")),
        "command_line": str(pick("command_line", "CommandLine", default="")),
        "parent_process": str(pick("parent_process", "ParentProcess", "ParentImage", "ParentProcessName", default="")),
        "registry_path": str(pick("registry_path", "RegistryPath", "TargetObject", default="")),
        "destination_ip": str(pick("destination_ip", "DestinationIp", "DestinationIP", default="")),
        "process_id": str(pick("process_id", "ProcessId", "NewProcessId", default="")),
        "logon_id": str(pick("logon_id", "LogonId", default="")),
        "severity": str(pick("severity", "Severity", default="INFO")),
        "raw_data": json.dumps(raw_for_storage, default=str),
    }

    def event_value(name: str) -> str:
        value = event_data.get(name)
        return "" if value in (None, "") else str(value)

    security_provider = "Microsoft-Windows-Security-Auditing"
    if provider == security_provider and channel == "Security" and event_id == "4624":
        # user_name is the account authenticated by this event, not its actor.
        normalized.update({
            "user_name": event_value("TargetUserName") or normalized["user_name"],
            "process_name": event_value("ProcessName") or normalized["process_name"],
            "process_id": event_value("ProcessId") or normalized["process_id"],
            "logon_id": event_value("TargetLogonId") or normalized["logon_id"],
        })
    elif provider == security_provider and channel == "Security" and event_id == "4625":
        normalized.update({
            "user_name": event_value("TargetUserName") or normalized["user_name"],
            "process_name": event_value("ProcessName") or normalized["process_name"],
            "process_id": event_value("ProcessId") or normalized["process_id"],
            "logon_id": event_value("SubjectLogonId") or normalized["logon_id"],
        })
    # 4104 ScriptBlockText remains event evidence; it is not a process command line.
    return normalized
