from sqlalchemy import inspect, text


EVENT_COLUMNS = {
    "channel": "VARCHAR(255)",
    "record_id": "VARCHAR(128)",
    "fingerprint": "VARCHAR(64)",
}

ALERT_COLUMNS = {
    "findings": "TEXT DEFAULT '[]'",
    "risk_explanation": "TEXT DEFAULT ''",
}

INCIDENT_COLUMNS = {"risk_explanation": "TEXT DEFAULT ''"}


def migrate_event_schema(engine) -> None:
    """Apply additive, repeatable SQLite schema changes without rewriting rows."""
    if "events" not in inspect(engine).get_table_names():
        return
    with engine.begin() as connection:
        columns = {column["name"] for column in inspect(connection).get_columns("events")}
        for name, definition in EVENT_COLUMNS.items():
            if name not in columns:
                connection.execute(text(f"ALTER TABLE events ADD COLUMN {name} {definition}"))
        # Historical rows intentionally remain fingerprint-null and are preserved.
        connection.execute(text(
            "CREATE UNIQUE INDEX IF NOT EXISTS ux_events_fingerprint ON events (fingerprint)"
        ))
        if "alerts" in inspect(connection).get_table_names():
            alert_columns = {column["name"] for column in inspect(connection).get_columns("alerts")}
            for name, definition in ALERT_COLUMNS.items():
                if name not in alert_columns:
                    connection.execute(text(f"ALTER TABLE alerts ADD COLUMN {name} {definition}"))
        if "incidents" in inspect(connection).get_table_names():
            incident_columns = {column["name"] for column in inspect(connection).get_columns("incidents")}
            for name, definition in INCIDENT_COLUMNS.items():
                if name not in incident_columns:
                    connection.execute(text(f"ALTER TABLE incidents ADD COLUMN {name} {definition}"))
