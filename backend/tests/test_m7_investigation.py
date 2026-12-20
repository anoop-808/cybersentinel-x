import json
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import main
from app.mitre.mapper import is_subtechnique, mappings_from_findings, technique


@pytest.fixture
def database(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'm7.db'}")
    main.Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    monkeypatch.setattr(main, "SessionLocal", factory)
    return factory


def test_catalog_validates_ids_and_distinguishes_subtechniques():
    assert technique("T1059.001")["name"] == "PowerShell"
    assert technique("T9999") is None
    assert is_subtechnique("T1059.001")
    assert not is_subtechnique("T1105")


def test_findings_preserve_sigma_provenance_and_reject_unknown_techniques():
    mappings = mappings_from_findings([{
        "origin": "sigma", "id": "rule-a", "mitre_techniques": ["T1059.001", "T1059.001", "T9999"],
        "evidence": "matched fields", "provenance": {"status": "stable"},
    }], 7)
    assert len(mappings) == 1
    assert mappings[0]["mapping_source"] == "sigma"
    assert mappings[0]["event_db_id"] == 7
    assert mappings[0]["is_subtechnique"] is True


def test_incident_investigation_is_evidence_scoped_and_timeline_is_stable(database):
    db = database()
    stamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
    first = main.Event(event_id="4625", timestamp=stamp, source="Microsoft-Windows-Security-Auditing", computer="HOST-A", user_name="target-account", destination_ip="", raw_data=json.dumps({"event_data": {"IpAddress": "192.0.2.1", "SubjectUserName": "actor"}}))
    second = main.Event(event_id="4688", timestamp=stamp, source="Windows", computer="HOST-A", user_name="target-account", destination_ip="203.0.113.9", raw_data="{}")
    db.add_all([first, second]); db.flush()
    first_id, second_id = first.id, second.id
    incident = main.Incident(incident_code="INC-0001", title="test", summary="evidence", severity="HIGH", risk_score=75, risk_explanation="highest event")
    db.add(incident); db.flush()
    incident_id = incident.id
    finding = {"origin": "sigma", "id": "rule-a", "rule_id": "rule-a", "mitre_techniques": ["T1059.001", "T1105"], "evidence": "rule evidence", "provenance": {"id": "rule-a"}}
    db.add(main.Alert(event_id=second.id, title="alert", severity="HIGH", risk_score=75, classification="Malicious", findings=json.dumps([finding]), mitre_techniques=json.dumps(["T1059.001", "T1105"])))
    db.add_all([main.IncidentEvent(incident_id=incident.id, event_id=second.id), main.IncidentEvent(incident_id=incident.id, event_id=first.id)])
    db.commit(); db.close()

    result = main.get_incident(incident_id)
    assert [item["event"]["id"] for item in result["timeline"]] == [first_id, second_id]
    assert result["source_ips"] == ["192.0.2.1"]
    assert result["destination_ips"] == ["203.0.113.9"]
    assert result["users"] == ["target-account"]
    assert {item["id"] for item in result["techniques"]} == {"T1059.001", "T1105"}
    assert all(item["event_db_id"] == second_id for item in result["technique_mappings"])
