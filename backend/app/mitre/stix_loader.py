"""Dependency-free loader for a selected ATT&CK STIX bundle."""
import json
from pathlib import Path
from typing import Any

def load_enterprise_catalog(path: str | Path) -> tuple[str, dict[str, dict[str, Any]]]:
    bundle = json.loads(Path(path).read_text(encoding="utf-8"))
    version = bundle.get("x_mitre_version") or bundle.get("version") or bundle.get("spec_version", "unknown")
    catalog = {}
    for obj in bundle.get("objects", []):
        if obj.get("type") == "attack-pattern" and not obj.get("x_mitre_deprecated", False):
            external = next((x["external_id"] for x in obj.get("external_references", []) if x.get("source_name") == "mitre-attack"), None)
            if external:
                tactics = [phase.get("phase_name", "") for phase in obj.get("kill_chain_phases", []) if phase.get("kill_chain_name") == "mitre-attack"]
                catalog[external] = {"id": external, "name": obj.get("name", external), "tactic": tactics[0] if tactics else "ATT&CK", "tactics": tactics, "description": obj.get("description", "")}
    return version, catalog
