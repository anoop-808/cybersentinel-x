from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import main
from app.correlation.engine import WINDOW_SECONDS, correlate_events
from app.detection.engine import DetectionEngine
from app.detection.scoring import aggregate_findings, score_findings


def event(event_id="1", computer="WIN-1", offset=0, **values):
    return {
        "id": int(event_id), "event_id": event_id, "computer": computer,
        "timestamp": (datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=offset)).isoformat(),
        **values,
    }


def finding(source="legacy", rule_id="rule-1", score=58):
    return {"origin": source, "rule_id": rule_id, "name": rule_id, "score": score, "severity": "high"}


def test_central_risk_scores_legacy_sigma_combined_and_deduplicated_findings():
    legacy, _ = aggregate_findings(event("1"), [finding()])
    sigma, _ = aggregate_findings(event("1"), [finding("sigma", "sigma-1", 75)])
    combined, suppressed = aggregate_findings(event("1"), [finding(), finding("sigma", "sigma-1", 75), finding()])

    assert score_findings(legacy, None)[0] == 41
    assert score_findings(sigma, None)[0] == 52
    assert score_findings(combined, None)[0] == 70
    assert suppressed == 1
    assert len(combined) == 2


def test_event_risk_explanation_and_benign_event_are_explainable():
    risk, rule_score, explanation = score_findings([], None)
    assert (risk, rule_score) == (0, 0)
    assert explanation == "No detection findings contributed to risk."
    engine = DetectionEngine()
    engine.model = None
    result = engine.analyze({"event_id": "4624", "source": "Microsoft-Windows-Security-Auditing", "channel": "Security"})
    assert result["risk_score"] == 0
    assert result["findings"] == []


def test_same_host_correlation_and_account_evidence_are_kept_separate_from_other_hosts():
    alerts = [{"event_id": 1, "risk_score": 80, "rule_hits": [], "findings": [finding()], "risk_explanation": "event one"}]
    same_host = event("2", offset=60, user_name="target-account")
    first = event("1", user_name="target-account")
    different_host = event("3", computer="WIN-2", offset=61)
    groups = correlate_events([first, same_host, different_host], alerts)
    assert groups[0]["event_db_ids"] == [1, 2]
    assert groups[0]["risk_explanation"].startswith("Incident risk is the highest event risk")
    assert all(3 not in group["event_db_ids"] for group in groups)


@pytest.mark.parametrize("offset,expected", [(WINDOW_SECONDS, 1), (WINDOW_SECONDS + 1, 2)])
def test_correlation_time_window_is_inclusive_at_boundary(offset, expected):
    alerts = [{"event_id": 1, "risk_score": 80, "rule_hits": []}, {"event_id": 2, "risk_score": 80, "rule_hits": []}]
    assert len(correlate_events([event("1"), event("2", offset=offset)], alerts)) == expected


@pytest.fixture
def database(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'm5.db'}")
    main.Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    monkeypatch.setattr(main, "SessionLocal", factory)
    return factory


def test_sigma_findings_create_idempotent_alert_and_incident(database, monkeypatch):
    db = database()
    db.add(main.Event(event_id="4688", timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc), source="Windows", channel="", computer="WIN-1", process_name="powershell.exe", command_line="-encodedcommand x", raw_data="{}"))
    db.commit()
    db.close()
    monkeypatch.setattr(main, "detector", DetectionEngine(model=None))

    main.rebuild_alerts_and_incidents()
    main.rebuild_alerts_and_incidents()
    db = database()
    try:
        alert = db.query(main.Alert).one()
        assert any(item["origin"] == "sigma" for item in __import__("json").loads(alert.findings))
        incident = db.query(main.Incident).one()
        assert incident.risk_explanation.startswith("Incident risk is the highest event risk")
        assert db.query(main.IncidentEvent).count() == 1
    finally:
        db.close()


def test_rebuild_failure_keeps_existing_derived_records(database, monkeypatch):
    db = database()
    db.add(main.Event(event_id="1", timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc), computer="WIN-1", raw_data="{}"))
    db.flush()
    db.add(main.Alert(event_id=1, title="existing", severity="HIGH", risk_score=75, classification="Malicious"))
    db.commit()
    db.close()
    monkeypatch.setattr(main, "detector", type("Broken", (), {"analyze": lambda self, _: (_ for _ in ()).throw(RuntimeError("broken"))})())
    with pytest.raises(RuntimeError, match="broken"):
        main.rebuild_alerts_and_incidents()
    db = database()
    try:
        assert db.query(main.Alert).one().title == "existing"
    finally:
        db.close()
