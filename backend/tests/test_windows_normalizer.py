import json

from app.ingestion.normalizer import normalize_record


SECURITY = "Microsoft-Windows-Security-Auditing"
POWERSHELL = "Microsoft-Windows-PowerShell"


def windows_event(provider, channel, event_id, event_data=None):
    return {
        "event_id": str(event_id),
        "timestamp": "2026-01-01T10:00:00Z",
        "provider": provider,
        "channel": channel,
        "raw_data": {"event_data": event_data or {}},
    }


def test_security_4624_normalizes_target_account_without_losing_evidence():
    record = windows_event(SECURITY, "Security", 4624, {
        "TargetUserName": "target-account", "TargetDomainName": "DOMAIN",
        "SubjectUserName": "actor-account", "SubjectDomainName": "AUTHORITY",
        "TargetLogonId": "0x11", "SubjectLogonId": "0x10", "LogonType": "3",
        "IpAddress": "192.0.2.10", "IpPort": "12345", "ProcessName": "C:\\Windows\\System32\\svc.exe",
        "ProcessId": "0x100", "AuthenticationPackageName": "Negotiate",
        "TargetUserSid": "S-1-5-21-target", "SubjectUserSid": "S-1-5-18",
    })

    event = normalize_record(record)

    assert event["source"] == SECURITY
    assert event["user_name"] == "target-account"
    assert event["logon_id"] == "0x11"
    assert event["process_name"].endswith("svc.exe")
    assert event["process_id"] == "0x100"
    assert event["destination_ip"] == ""
    assert json.loads(event["raw_data"])["event_data"] == record["raw_data"]["event_data"]
    assert json.loads(event["raw_data"])["channel"] == "Security"


def test_security_4625_keeps_actor_and_target_distinct_in_raw_evidence():
    record = windows_event(SECURITY, "Security", 4625, {
        "TargetUserName": "failed-target", "SubjectUserName": "initiating-actor",
        "SubjectLogonId": "0x20", "IpAddress": "198.51.100.7", "IpPort": "4444",
        "Status": "0xc000006d", "SubStatus": "0xc000006a", "FailureReason": "bad password",
        "ProcessName": "C:\\Windows\\System32\\lsass.exe", "ProcessId": "0x200",
        "AuthenticationPackageName": "NtLmSsp",
    })

    event = normalize_record(record)

    assert event["user_name"] == "failed-target"
    assert event["logon_id"] == "0x20"
    assert event["destination_ip"] == ""
    evidence = json.loads(event["raw_data"])["event_data"]
    assert evidence["SubjectUserName"] == "initiating-actor"
    assert evidence["IpAddress"] == "198.51.100.7"


def test_powershell_4104_preserves_script_evidence_without_command_line():
    record = windows_event(POWERSHELL, "Microsoft-Windows-PowerShell/Operational", 4104, {
        "ScriptBlockText": "Write-Output 'sanitized'", "ScriptBlockId": "block-id",
        "MessageNumber": "1", "MessageTotal": "1", "Path": "",
    })

    event = normalize_record(record)

    assert event["command_line"] == ""
    evidence = json.loads(event["raw_data"])["event_data"]
    assert evidence == record["raw_data"]["event_data"]
    assert evidence["ScriptBlockText"] == "Write-Output 'sanitized'"
    assert (evidence["ScriptBlockId"], evidence["MessageNumber"], evidence["MessageTotal"], evidence["Path"]) == ("block-id", "1", "1", "")


def test_capitalized_event_data_is_preserved_for_security_events():
    record = {
        "event_id": "4624",
        "timestamp": "2026-01-01T10:00:00Z",
        "provider": SECURITY,
        "channel": "Security",
        "EventData": {"TargetUserName": "target-account", "TargetLogonId": "0x11"},
        "raw_data": {"message": "sanitized"},
    }

    event = normalize_record(record)

    assert (event["user_name"], event["logon_id"]) == ("target-account", "0x11")
    assert json.loads(event["raw_data"])["EventData"] == record["EventData"]


def test_windows_mapping_requires_provider_channel_and_event_id_match():
    record = windows_event("Other-Provider", "Security", 4624, {"TargetUserName": "target-account"})
    record["command_line"] = "generic-command"
    channel_mismatch = windows_event(SECURITY, "System", 4624, {"TargetUserName": "other-target"})

    event = normalize_record(record)
    wrong_channel = normalize_record(channel_mismatch)

    assert event["user_name"] == "UNKNOWN"
    assert event["command_line"] == "generic-command"
    assert wrong_channel["user_name"] == "UNKNOWN"


def test_missing_or_empty_event_data_and_generic_json_remain_compatible():
    missing = normalize_record(windows_event(SECURITY, "Security", 4624))
    empty = normalize_record(windows_event(SECURITY, "Security", 4625, {"TargetUserName": "", "ProcessId": None}))
    generic = normalize_record({"Id": "custom", "TimeCreated": "2026-01-01T10:00:00Z", "ProviderName": "Custom", "CommandLine": "run"})

    assert (missing["user_name"], empty["user_name"]) == ("UNKNOWN", "UNKNOWN")
    assert generic["event_id"] == "custom"
    assert generic["command_line"] == "run"
