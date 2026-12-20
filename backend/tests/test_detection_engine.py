from app.detection.engine import DetectionEngine


def test_sigma_and_legacy_findings_preserve_distinct_rule_provenance():
    result = DetectionEngine().analyze({
        "event_id": "4688", "process_name": "powershell.exe", "command_line": "-EncodedCommand sanitized",
        "event_type": "Process Creation", "raw_data": "{}",
    })

    sigma = [finding for finding in result["findings"] if finding["origin"] == "sigma"]
    assert len(sigma) == 1
    assert sigma[0]["id"] == "11111111-1111-4111-8111-111111111111"
    assert sigma[0]["source"] == "Sigma"
    assert sigma[0]["matched_fields"] == {"Image": "powershell.exe", "CommandLine": "-encodedcommand sanitized"}
    assert sigma[0]["mitre_techniques"] == ["T1059.001"]
    assert "Suspicious PowerShell" in result["rule_hits"]


def test_security_logons_are_not_automatically_malicious():
    engine = DetectionEngine()
    for event_id in ("4624", "4625"):
        result = engine.analyze({
            "event_id": event_id,
            "source": "Microsoft-Windows-Security-Auditing",
            "channel": "Security",
            "event_type": f"Security {event_id}",
            "user_name": "sanitized-target",
            "raw_data": '{"event_data":{"IpAddress":"192.0.2.1"}}',
        })
        assert result["findings"] == []


def test_script_block_text_is_not_evaluated_as_a_process_command_line():
    result = DetectionEngine().analyze({
        "event_id": "4104",
        "source": "Microsoft-Windows-PowerShell",
        "channel": "Microsoft-Windows-PowerShell/Operational",
        "event_type": "Script Block Logging",
        "command_line": "",
        "raw_data": '{"event_data":{"ScriptBlockText":"powershell -EncodedCommand sanitized"}}',
    })

    assert result["findings"] == []
    assert result["rule_hits"] == []
