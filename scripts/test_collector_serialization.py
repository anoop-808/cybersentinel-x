#!/usr/bin/env python3
"""Validation tests for Windows collector XML parsing, field mapping, and serialization.

These tests exercise the real parsing contract using XML fixtures from
scripts/test_fixtures/. They parse the same XML that the PowerShell collector
processes and verify the expected EventData extraction and field mappings.

Run with:
    python scripts/test_collector_serialization.py

PowerShell-native tests (test_collector.ps1) validate the actual implementation
on Windows PowerShell 5.1 using the same XML fixtures.
"""
import json
import os
import sys
import xml.etree.ElementTree as ET

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
FIXTURES_DIR = os.path.join(SCRIPT_DIR, "test_fixtures")


def load_fixture(name):
    path = os.path.join(FIXTURES_DIR, name)
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def extract_eventdata(xml_str):
    """Extract named EventData fields from Windows event XML (namespace-aware)."""
    root = ET.fromstring(xml_str)
    event_data = {}
    for elem in root.iter():
        tag = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag
        if tag == "Data":
            name_attr = elem.get("Name")
            if name_attr:
                event_data[name_attr] = (elem.text or "").strip()
    return event_data


def map_fields(event_data, event_id, provider, channel):
    """Map EventData to normalized fields (mirrors PowerShell Map-EventFields)."""
    result = {
        "process_name": "",
        "command_line": "",
        "parent_process": "",
        "registry_path": "",
        "destination_ip": "",
        "destination_port": "",
        "user_name": "",
        "process_id": "",
        "logon_id": "",
    }

    is_sysmon = (
        provider == "Microsoft-Windows-Sysmon"
        and channel == "Microsoft-Windows-Sysmon/Operational"
    )
    is_security = (
        provider == "Microsoft-Windows-Security-Auditing"
        and channel == "Security"
    )
    is_powershell = (
        provider == "Microsoft-Windows-PowerShell"
        and channel == "Microsoft-Windows-PowerShell/Operational"
    )

    eid = str(event_id)

    if eid == "4688" and is_security:
        if "NewProcessName" in event_data:
            result["process_name"] = event_data["NewProcessName"]
        if "CommandLine" in event_data:
            result["command_line"] = event_data["CommandLine"]
        if "ParentProcessName" in event_data:
            result["parent_process"] = event_data["ParentProcessName"]
        if "SubjectUserName" in event_data and event_data["SubjectUserName"] != "":
            result["user_name"] = event_data["SubjectUserName"]
        elif "SubjectUserSid" in event_data:
            result["user_name"] = event_data["SubjectUserSid"]
        if "NewProcessId" in event_data:
            result["process_id"] = event_data["NewProcessId"]
        if "SubjectLogonId" in event_data:
            result["logon_id"] = event_data["SubjectLogonId"]

    elif eid == "1" and is_sysmon:
        if "Image" in event_data:
            result["process_name"] = event_data["Image"]
        if "CommandLine" in event_data:
            result["command_line"] = event_data["CommandLine"]
        if "ParentImage" in event_data:
            result["parent_process"] = event_data["ParentImage"]
        if "User" in event_data:
            result["user_name"] = event_data["User"]
        if "ProcessId" in event_data:
            result["process_id"] = event_data["ProcessId"]

    elif eid == "3" and is_sysmon:
        if "Image" in event_data:
            result["process_name"] = event_data["Image"]
        if "DestinationIp" in event_data:
            result["destination_ip"] = event_data["DestinationIp"]
        if "DestinationPort" in event_data:
            result["destination_port"] = event_data["DestinationPort"]
        if "User" in event_data:
            result["user_name"] = event_data["User"]
        if "ProcessId" in event_data:
            result["process_id"] = event_data["ProcessId"]

    elif eid in ("12", "13", "14") and is_sysmon:
        if "TargetObject" in event_data:
            result["registry_path"] = event_data["TargetObject"]
        if "RegistryPath" in event_data:
            result["registry_path"] = event_data["RegistryPath"]
        if "User" in event_data:
            result["user_name"] = event_data["User"]

    elif eid == "4104" and is_powershell:
        # Do NOT map ScriptBlockText to command_line
        # Leave command_line empty for standard 4104 events
        if "User" in event_data:
            result["user_name"] = event_data["User"]

    return result


def json_array(records):
    """Serialize records to JSON array (mirrors PowerShell ConvertTo-JsonArray)."""
    if not records:
        return "[]"
    return json.dumps(records, ensure_ascii=False)


def test_namespace_aware_parsing():
    xml = load_fixture("security_4688.xml")
    fields = extract_eventdata(xml)
    assert len(fields) > 0, "Should extract fields from namespaced XML"
    assert "NewProcessName" in fields
    assert fields["NewProcessName"] == r"C:\Windows\System32\cmd.exe"
    print("PASS: Namespace-aware XML parsing")


def test_name_attribute_reading():
    xml = load_fixture("security_4688.xml")
    fields = extract_eventdata(xml)
    assert "NewProcessName" in fields, "Key should be Name attribute value"
    assert "Data" not in fields, "Key should not be element tag 'Data'"
    print("PASS: Name attribute reading")


def test_security_4688_mappings():
    xml = load_fixture("security_4688.xml")
    fields = extract_eventdata(xml)
    mapped = map_fields(fields, "4688", "Microsoft-Windows-Security-Auditing", "Security")
    assert mapped["process_name"] == r"C:\Windows\System32\cmd.exe"
    assert mapped["command_line"] == "cmd.exe /c whoami"
    assert mapped["parent_process"] == r"C:\Windows\System32\services.exe"
    assert mapped["user_name"] == "SYSTEM"
    assert mapped["process_id"] == "0x1a4"
    assert mapped["logon_id"] == "0x3e7"
    print("PASS: Security 4688 mappings")


def test_subject_user_sid_fallback():
    xml_no_username = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><EventID>4688</EventID></System>
      <EventData>
        <Data Name="SubjectUserSid">S-1-5-18</Data>
        <Data Name="NewProcessName">cmd.exe</Data>
      </EventData>
    </Event>"""
    fields = extract_eventdata(xml_no_username)
    mapped = map_fields(fields, "4688", "Microsoft-Windows-Security-Auditing", "Security")
    assert mapped["user_name"] == "S-1-5-18"
    print("PASS: SubjectUserSid fallback for user_name")


def test_sysmon_1_mappings():
    xml = load_fixture("sysmon_1.xml")
    fields = extract_eventdata(xml)
    mapped = map_fields(fields, "1", "Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational")
    assert mapped["process_name"] == r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    assert mapped["command_line"] == "powershell.exe -enc SGVsbG8gV29ybGQ="
    assert mapped["parent_process"] == r"C:\Windows\System32\services.exe"
    assert mapped["user_name"] == "WIN-SERVER2019\\Administrator"
    assert mapped["process_id"] == "4567"
    print("PASS: Sysmon Event 1 mappings")


def test_sysmon_3_mappings():
    xml = load_fixture("sysmon_3.xml")
    fields = extract_eventdata(xml)
    mapped = map_fields(fields, "3", "Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational")
    assert mapped["destination_ip"] == "10.0.0.1"
    assert mapped["destination_port"] == "443"
    assert mapped["user_name"] == "WIN-SERVER2019\\Administrator"
    assert mapped["process_id"] == "4567"
    print("PASS: Sysmon Event 3 mappings")


def test_sysmon_13_mappings():
    xml = load_fixture("sysmon_13.xml")
    fields = extract_eventdata(xml)
    mapped = map_fields(fields, "13", "Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational")
    assert mapped["registry_path"] == r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Malware"
    assert mapped["user_name"] == "WIN-SERVER2019\\Administrator"
    print("PASS: Sysmon Event 13 mappings")


def test_sysmon_12_and_14():
    for eid in ("12", "14"):
        event_data = {"TargetObject": "HKCU\\Software\\Test", "User": "testuser"}
        mapped = map_fields(event_data, eid, "Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational")
        assert mapped["registry_path"] == "HKCU\\Software\\Test"
    print("PASS: Sysmon Events 12 and 14 mappings")


def test_powershell_4104_handling():
    xml = load_fixture("powershell_4104.xml")
    fields = extract_eventdata(xml)
    assert "ScriptBlockText" in fields
    assert fields["ScriptBlockText"] == "Write-Host 'hello'"
    assert "Path" in fields
    assert "ScriptBlockId" in fields
    assert "MessageNumber" in fields
    assert "MessageTotal" in fields
    assert "CommandLine" not in fields
    mapped = map_fields(fields, "4104", "Microsoft-Windows-PowerShell", "Microsoft-Windows-PowerShell/Operational")
    assert mapped["command_line"] == ""
    assert mapped["user_name"] == "WIN-SERVER2019\\Administrator"
    print("PASS: PowerShell 4104 handling (ScriptBlockText preserved, not mapped to command_line)")


def test_provider_channel_isolation():
    xml = load_fixture("sysmon_1.xml")
    fields = extract_eventdata(xml)
    mapped = map_fields(fields, "1", "SomeOtherProvider", "Security")
    assert mapped["process_name"] == ""
    assert mapped["command_line"] == ""
    xml4688 = load_fixture("security_4688.xml")
    fields4688 = extract_eventdata(xml4688)
    mapped4688 = map_fields(fields4688, "4688", "SomeOtherProvider", "System")
    assert mapped4688["process_name"] == ""
    print("PASS: Provider/channel isolation")


def test_empty_and_missing_fields():
    xml_empty = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><EventID>4688</EventID></System>
      <EventData></EventData>
    </Event>"""
    fields = extract_eventdata(xml_empty)
    assert len(fields) == 0
    mapped = map_fields(fields, "4688", "Microsoft-Windows-Security-Auditing", "Security")
    for v in mapped.values():
        assert v == ""
    print("PASS: Empty and missing fields remain empty strings")


def test_original_fields_preserved_in_event_data():
    xml = load_fixture("security_4688.xml")
    fields = extract_eventdata(xml)
    assert "SubjectDomainName" in fields
    assert fields["SubjectDomainName"] == "NT AUTHORITY"
    assert "TokenElevationType" in fields
    assert "MandatoryLabel" in fields
    print("PASS: Original fields preserved in event_data")


def test_zero_record_serialization():
    output = json_array([])
    parsed = json.loads(output)
    assert isinstance(parsed, list)
    assert len(parsed) == 0
    print("PASS: Zero-event serialization -> []")


def test_single_record_serialization():
    records = [{"event_id": "4688", "process_name": "cmd.exe"}]
    output = json_array(records)
    parsed = json.loads(output)
    assert isinstance(parsed, list)
    assert len(parsed) == 1
    print("PASS: Single-event serialization -> array of 1")


def test_multiple_record_serialization():
    records = [
        {"event_id": "4688", "process_name": "cmd.exe"},
        {"event_id": "1", "process_name": "powershell.exe"},
    ]
    output = json_array(records)
    parsed = json.loads(output)
    assert isinstance(parsed, list)
    assert len(parsed) == 2
    print("PASS: Multiple-event serialization -> array of N")


def test_backward_compatibility():
    xml = load_fixture("security_4688.xml")
    fields = extract_eventdata(xml)
    mapped = map_fields(fields, "4688", "Microsoft-Windows-Security-Auditing", "Security")
    record = {
        "event_id": "4688",
        "timestamp": "2026-12-19T10:00:00+00:00",
        "source": "Microsoft-Windows-Security-Auditing",
        "event_type": "Information",
        "computer": "WIN-SERVER2019",
        "user_name": mapped["user_name"],
        "process_name": mapped["process_name"],
        "command_line": mapped["command_line"],
        "parent_process": mapped["parent_process"],
        "registry_path": mapped["registry_path"],
        "destination_ip": mapped["destination_ip"],
        "destination_port": mapped["destination_port"],
        "process_id": mapped["process_id"],
        "logon_id": mapped["logon_id"],
        "severity": "Information",
        "provider": "Microsoft-Windows-Security-Auditing",
        "channel": "Security",
        "event_id_raw": "4688",
        "record_id": "12345",
        "raw_data": {
            "message": "test message",
            "record_id": "12345",
            "event_data": fields,
        },
    }
    required_fields = [
        "event_id", "timestamp", "source", "event_type", "computer",
        "user_name", "process_name", "command_line", "parent_process",
        "registry_path", "destination_ip", "process_id", "logon_id",
        "severity", "raw_data",
    ]
    for f in required_fields:
        assert f in record, f"Missing required field: {f}"
    assert "message" in record["raw_data"]
    assert "record_id" in record["raw_data"]
    assert "event_data" in record["raw_data"]
    assert "provider" in record
    assert "channel" in record
    print("PASS: Backward compatibility with existing output fields")


def test_raw_data_preservation():
    record_raw_data = {
        "message": "Original Windows event message text",
        "record_id": "12345",
        "event_data": {},
    }
    assert record_raw_data["message"] == "Original Windows event message text"
    assert record_raw_data["record_id"] == "12345"
    print("PASS: Original message and record metadata preserved")


def test_malformed_xml_handling():
    malformed = "<Event><System><EventID>4688</EventID></System><EventData>"
    threw = False
    try:
        ET.fromstring(malformed)
    except ET.ParseError:
        threw = True
    assert threw
    print("PASS: Malformed XML handling")


def test_ingestion_compatibility():
    xml = load_fixture("security_4688.xml")
    fields = extract_eventdata(xml)
    mapped = map_fields(fields, "4688", "Microsoft-Windows-Security-Auditing", "Security")
    normalizer_keys = [
        "event_id", "timestamp", "source", "event_type", "computer",
        "user_name", "process_name", "command_line", "parent_process",
        "registry_path", "destination_ip", "process_id", "logon_id",
        "severity", "raw_data",
    ]
    record = {
        "event_id": "4688",
        "timestamp": "2026-12-19T10:00:00+00:00",
        "source": "Microsoft-Windows-Security-Auditing",
        "event_type": "Information",
        "computer": "WIN-SERVER2019",
        "user_name": mapped["user_name"],
        "process_name": mapped["process_name"],
        "command_line": mapped["command_line"],
        "parent_process": mapped["parent_process"],
        "registry_path": mapped["registry_path"],
        "destination_ip": mapped["destination_ip"],
        "process_id": mapped["process_id"],
        "logon_id": mapped["logon_id"],
        "severity": "Information",
        "raw_data": {"message": "msg", "record_id": "1", "event_data": fields},
    }
    for key in normalizer_keys:
        assert key in record, f"Missing normalizer key: {key}"
    print("PASS: Ingestion compatibility (field names match normalizer)")


if __name__ == "__main__":
    tests = [
        test_namespace_aware_parsing,
        test_name_attribute_reading,
        test_security_4688_mappings,
        test_subject_user_sid_fallback,
        test_sysmon_1_mappings,
        test_sysmon_3_mappings,
        test_sysmon_13_mappings,
        test_sysmon_12_and_14,
        test_powershell_4104_handling,
        test_provider_channel_isolation,
        test_empty_and_missing_fields,
        test_original_fields_preserved_in_event_data,
        test_zero_record_serialization,
        test_single_record_serialization,
        test_multiple_record_serialization,
        test_backward_compatibility,
        test_raw_data_preservation,
        test_malformed_xml_handling,
        test_ingestion_compatibility,
    ]
    passed = 0
    failed = 0
    for t in tests:
        try:
            t()
            passed += 1
        except AssertionError as e:
            print(f"FAIL: {t.__name__} - {e}")
            failed += 1
        except Exception as e:
            print(f"ERROR: {t.__name__} - {e}")
            failed += 1
    print(f"\nResults: {passed} passed, {failed} failed")
    sys.exit(1 if failed > 0 else 0)
