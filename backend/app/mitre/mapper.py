MITRE_VERSION = "local-baseline"
MITRE_SOURCE = "https://github.com/mitre-attack/attack-stix-data"
MITRE_CATALOG = {
    "T1059.001": {"id": "T1059.001", "name": "PowerShell", "tactic": "Execution", "description": "Command and scripting interpreter using PowerShell.", "source": MITRE_SOURCE, "version": MITRE_VERSION},
    "T1547.001": {"id": "T1547.001", "name": "Registry Run Keys / Startup Folder", "tactic": "Persistence", "description": "Persistence through startup registry locations.", "source": MITRE_SOURCE, "version": MITRE_VERSION},
    "T1105": {"id": "T1105", "name": "Ingress Tool Transfer", "tactic": "Command and Control", "description": "Transfer tools or files into an environment.", "source": MITRE_SOURCE, "version": MITRE_VERSION},
    "T1071.001": {"id": "T1071.001", "name": "Web Protocols", "tactic": "Command and Control", "description": "Application-layer communication over web protocols.", "source": MITRE_SOURCE, "version": MITRE_VERSION},
    "T1204.002": {"id": "T1204.002", "name": "Malicious File", "tactic": "Execution", "description": "User execution of a malicious file.", "source": MITRE_SOURCE, "version": MITRE_VERSION},
}


def technique(technique_id: str) -> dict | None:
    """Return only catalogued ATT&CK techniques; unknown IDs are not mapped."""
    return MITRE_CATALOG.get(technique_id)


def is_subtechnique(technique_id: str) -> bool:
    return technique_id.count(".") == 1 and technique(technique_id) is not None


def mappings_from_findings(findings: list[dict], event_db_id: int) -> list[dict]:
    """Preserve validated finding-to-technique evidence without event-ID inference."""
    mappings = []
    seen = set()
    for finding in findings:
        for technique_id in finding.get("mitre_techniques", []):
            item = technique(str(technique_id))
            if not item:
                continue
            key = (event_db_id, technique_id, finding.get("rule_source") or finding.get("origin"), finding.get("rule_id") or finding.get("id"))
            if key in seen:
                continue
            seen.add(key)
            mappings.append({
                **item,
                "is_subtechnique": is_subtechnique(technique_id),
                "mapping_source": finding.get("rule_source") or finding.get("origin", "unknown"),
                "rule_id": finding.get("rule_id") or finding.get("id", ""),
                "event_db_id": event_db_id,
                "evidence": finding.get("evidence", ""),
                "provenance": finding.get("provenance", {}),
            })
    return sorted(mappings, key=lambda item: (item["id"], item["event_db_id"], item["rule_id"]))


def map_event_to_mitre(event: dict) -> list[dict]:
    text = " ".join(str(event.get(k, "")) for k in ["event_type", "process_name", "command_line", "registry_path", "destination_ip", "raw_data"]).lower()
    matches = []
    if "powershell" in text:
        matches.append({**MITRE_CATALOG["T1059.001"], "evidence": "powershell in process or command telemetry"})
    if "currentversion\\run" in text or "run\\" in text:
        matches.append({**MITRE_CATALOG["T1547.001"], "evidence": "CurrentVersion\\Run path in registry telemetry"})
    if "invoke-webrequest" in text or "download" in text:
        matches.append({**MITRE_CATALOG["T1105"], "evidence": "Invoke-WebRequest or download in command telemetry"})
    if "203.0.113." in text or "198.51.100." in text:
        matches.append({**MITRE_CATALOG["T1071.001"], "evidence": "external web address in network telemetry"})
    if "word.exe->powershell.exe" in text or "excel.exe->powershell.exe" in text:
        matches.append({**MITRE_CATALOG["T1204.002"], "evidence": "Office-to-PowerShell parent process chain"})
    return matches
