import json
import asyncio

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app import main
from app.db.migrations import migrate_event_schema
from app.ingestion.normalizer import normalize_record


def record(*, computer="WIN-TEST", channel="Security", provider="Microsoft-Windows-Security-Auditing", record_id="42"):
    return {
        "event_id": "4624",
        "timestamp": "2026-01-01T10:00:00Z",
        "provider": provider,
        "channel": channel,
        "record_id": record_id,
        "computer": computer,
        "raw_data": {"event_data": {"TargetUserName": "sanitized-user", "TargetLogonId": "0x1"}},
    }


@pytest.fixture
def database(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}")
    main.Base.metadata.create_all(engine)
    migrate_event_schema(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    monkeypatch.setattr(main, "SessionLocal", factory)
    return factory


def test_migration_preserves_an_old_schema_database(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE events (id INTEGER PRIMARY KEY, event_id VARCHAR(64), raw_data TEXT)"))
        connection.execute(text("INSERT INTO events (event_id, raw_data) VALUES ('legacy', '{}')"))

    migrate_event_schema(engine)

    with engine.connect() as connection:
        columns = {row[1] for row in connection.execute(text("PRAGMA table_info(events)"))}
        assert {"channel", "record_id", "fingerprint"} <= columns
        assert connection.execute(text("SELECT count(*) FROM events")).scalar_one() == 1


def test_windows_evidence_metadata_and_event_data_persist(database):
    created, duplicates = main.save_events_result([record()])

    db = database()
    try:
        stored = db.query(main.Event).one()
        assert (created, duplicates) == (1, 0)
        assert (stored.channel, stored.record_id) == ("Security", "42")
        assert json.loads(stored.raw_data)["event_data"]["TargetUserName"] == "sanitized-user"
        assert main.event_dict(stored)["channel"] == "Security"
    finally:
        db.close()


def test_repeated_and_distinct_records_are_handled_by_identity(database):
    first = record()
    assert main.save_events_result([first]) == (1, 0)
    assert main.save_events_result([first]) == (0, 1)
    assert main.save_events_result([
        record(channel="System"),
        record(computer="WIN-OTHER"),
        record(provider="Other-Provider"),
    ]) == (3, 0)


def test_missing_record_id_uses_a_stable_payload_fallback(database):
    without_id = record(record_id="")
    changed = record(record_id="")
    changed["raw_data"]["event_data"]["TargetUserName"] = "other-sanitized-user"

    assert main.save_events_result([without_id]) == (1, 0)
    assert main.save_events_result([without_id]) == (0, 1)
    assert main.save_events_result([changed]) == (1, 0)


def test_validation_happens_before_the_batch_transaction(database):
    invalid = record()
    invalid["timestamp"] = "not-a-timestamp"

    with pytest.raises(ValueError):
        main.save_events_result([record(), invalid])

    db = database()
    try:
        assert db.query(main.Event).count() == 0
    finally:
        db.close()


def test_old_json_and_csv_shaped_records_remain_normalizable(database):
    json_record = {"Id": "json-event", "TimeCreated": "2026-01-01T10:00:00Z", "ProviderName": "Custom", "CommandLine": "run"}
    csv_record = {"event_id": "csv-event", "timestamp": "2026-01-01T10:00:01Z", "source": "Custom", "computer": "CSV-HOST"}

    assert main.save_events_result([json_record, csv_record]) == (2, 0)


def test_serialized_raw_evidence_remains_a_json_object():
    record_with_serialized_raw = record()
    record_with_serialized_raw["raw_data"] = json.dumps(record_with_serialized_raw["raw_data"])

    normalized = normalize_record(record_with_serialized_raw)

    assert isinstance(json.loads(normalized["raw_data"]), dict)


def test_ingest_response_keeps_existing_fields_and_reports_duplicates(database):
    payload = json.dumps([record(), {"timestamp": "invalid"}]).encode()

    class Upload:
        filename = "events.json"

        async def read(self):
            return payload

    first = asyncio.run(main.ingest(Upload()))
    second = asyncio.run(main.ingest(Upload()))

    assert {"accepted", "rejected", "alerts_generated", "incidents_created", "status"} <= first.keys()
    assert (first["accepted"], first["rejected"], first["duplicates"]) == (1, 1, 0)
    assert (second["accepted"], second["rejected"], second["duplicates"]) == (0, 1, 1)


def test_persisted_events_survive_a_detection_failure(database, monkeypatch):
    class Upload:
        filename = "events.json"

        async def read(self):
            return json.dumps([record()]).encode()

    monkeypatch.setattr(main, "rebuild_alerts_and_incidents", lambda: (_ for _ in ()).throw(RuntimeError("detection unavailable")))

    response = asyncio.run(main.ingest(Upload()))
    db = database()
    try:
        assert db.query(main.Event).count() == 1
    finally:
        db.close()
    assert response["status"] == "ingested_with_detection_error"
    assert response["detection_error"] == "detection unavailable"
