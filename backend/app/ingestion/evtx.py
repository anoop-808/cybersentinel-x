"""Small adapter around python-evtx; the application still owns normalization."""
from __future__ import annotations
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from .normalizer import normalize_record

def parse_evtx(path: str | Path) -> list[dict[str, Any]]:
    try:
        from Evtx.Evtx import Evtx
    except ImportError as exc:
        raise RuntimeError("EVTX support requires the python-evtx package") from exc
    records = []
    with Evtx(str(path)) as log:
        for index, record in enumerate(log.records(), start=1):
            xml = record.xml()
            root = ET.fromstring(xml)
            values = {child.attrib["Name"]: child.text or "" for child in root.iter() if child.tag.rsplit("}", 1)[-1] == "Data" and child.attrib.get("Name")}
            system = next((node for node in root.iter() if node.tag.rsplit("}", 1)[-1] == "System"), None)
            def text(name: str) -> str:
                node = next((n for n in system.iter() if n.tag.rsplit("}", 1)[-1] == name), None) if system is not None else None
                if node is None:
                    return ""
                return node.attrib.get("SystemTime") or node.attrib.get("Name") or node.text or ""
            raw = {"xml": xml, "system": {key: text(key) for key in ("Provider", "EventID", "TimeCreated", "Computer", "Channel", "EventRecordID")}, "data": values}
            records.append(normalize_record({"event_id": f"{text('Channel')}:{text('EventRecordID') or index}", "timestamp": text("TimeCreated").replace("Z", "+00:00"), "source": text("Provider"), "event_type": f"Event {text('EventID')}", "computer": text("Computer"), "raw_data": raw, **values}, index))
    return records
