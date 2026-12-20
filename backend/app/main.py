from datetime import datetime, timedelta, timezone
from pathlib import Path
import csv
import io
import json
import os
import tempfile
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from sqlalchemy import create_engine, Column, Integer, String, DateTime, Text, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import declarative_base, sessionmaker

from .detection.engine import DetectionEngine
from .services.seed import seed_demo_data
from .correlation.engine import correlate_events
from .mitre.mapper import MITRE_CATALOG, map_event_to_mitre, mappings_from_findings
from .ingestion.normalizer import normalize_record
from .ingestion.identity import event_fingerprint
from .ingestion.evtx import parse_evtx
from .db.migrations import migrate_event_schema
from .detection.sigma_adapter import load_rules, py_sigma_available
from .services.windows_collection import CollectionError, VBoxCollectionSettings, WindowsCollectionManager

BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)
DB_PATH = Path(os.environ.get("CYBERSENTINEL_DB_PATH", DATA_DIR / "cybersentinel.db")).expanduser().resolve()
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
engine = create_engine(f"sqlite:///{DB_PATH}", connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()


class Event(Base):
    __tablename__ = "events"
    id = Column(Integer, primary_key=True)
    event_id = Column(String(64), index=True)
    timestamp = Column(DateTime, index=True)
    source = Column(String(64), default="Windows")
    channel = Column(String(255), default="")
    record_id = Column(String(128), default="")
    fingerprint = Column(String(64), index=True, unique=True, nullable=True)
    event_type = Column(String(100), index=True)
    computer = Column(String(120))
    user_name = Column(String(120))
    process_name = Column(String(255))
    command_line = Column(Text)
    parent_process = Column(String(255))
    registry_path = Column(String(500))
    destination_ip = Column(String(64))
    process_id = Column(String(64))
    logon_id = Column(String(64))
    severity = Column(String(32), default="INFO")
    raw_data = Column(Text, default="{}")


class Alert(Base):
    __tablename__ = "alerts"
    id = Column(Integer, primary_key=True)
    event_id = Column(Integer, index=True)
    title = Column(String(255))
    severity = Column(String(32))
    risk_score = Column(Integer)
    classification = Column(String(64))
    rule_hits = Column(Text, default="[]")
    explanation = Column(Text, default="")
    mitre_techniques = Column(Text, default="[]")
    findings = Column(Text, default="[]")
    risk_explanation = Column(Text, default="")
    status = Column(String(32), default="Open")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class Incident(Base):
    __tablename__ = "incidents"
    id = Column(Integer, primary_key=True)
    incident_code = Column(String(32), unique=True)
    title = Column(String(255))
    summary = Column(Text)
    severity = Column(String(32))
    risk_score = Column(Integer)
    risk_explanation = Column(Text, default="")
    status = Column(String(32), default="Investigating")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class IncidentEvent(Base):
    __tablename__ = "incident_events"
    id = Column(Integer, primary_key=True)
    incident_id = Column(Integer, index=True)
    event_id = Column(Integer, index=True)


Base.metadata.create_all(engine)

app = FastAPI(title="CyberSentinel-X API", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

detector = DetectionEngine()


def dt_to_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def event_dict(e: Event) -> dict[str, Any]:
    return {
        "id": e.id,
        "event_id": e.event_id,
        "timestamp": dt_to_iso(e.timestamp),
        "source": e.source,
        "channel": e.channel,
        "record_id": e.record_id,
        "event_type": e.event_type,
        "computer": e.computer,
        "user_name": e.user_name,
        "process_name": e.process_name,
        "command_line": e.command_line,
        "parent_process": e.parent_process,
        "registry_path": e.registry_path,
        "destination_ip": e.destination_ip,
        "process_id": e.process_id,
        "logon_id": e.logon_id,
        "severity": e.severity,
        "raw_data": json.loads(e.raw_data or "{}"),
    }


def alert_dict(a: Alert) -> dict[str, Any]:
    return {
        "id": a.id,
        "event_id": a.event_id,
        "title": a.title,
        "severity": a.severity,
        "risk_score": a.risk_score,
        "classification": a.classification,
        "rule_hits": json.loads(a.rule_hits or "[]"),
        "explanation": a.explanation,
        "mitre_techniques": json.loads(a.mitre_techniques or "[]"),
        "findings": json.loads(a.findings or "[]"),
        "risk_explanation": a.risk_explanation or "",
        "status": a.status,
        "created_at": dt_to_iso(a.created_at),
    }


def incident_dict(i: Incident) -> dict[str, Any]:
    return {
        "id": i.id,
        "incident_code": i.incident_code,
        "title": i.title,
        "summary": i.summary,
        "severity": i.severity,
        "risk_score": i.risk_score,
        "risk_explanation": i.risk_explanation or "",
        "status": i.status,
        "created_at": dt_to_iso(i.created_at),
    }


def save_events_result(records: list[dict[str, Any]]) -> tuple[int, int]:
    normalized = []
    for index, record in enumerate(records, start=1):
        item = normalize_record(record, index)
        item["fingerprint"] = event_fingerprint(item, record)
        normalized.append(item)

    db = SessionLocal()
    created = 0
    try:
        with db.begin():
            for item in normalized:
                result = db.execute(
                    sqlite_insert(Event).values(**item).on_conflict_do_nothing(index_elements=["fingerprint"])
                )
                created += result.rowcount
        return created, len(normalized) - created
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def save_events(records: list[dict[str, Any]]) -> int:
    return save_events_result(records)[0]


def rebuild_alerts_and_incidents() -> None:
    db = SessionLocal()
    try:
        events = db.scalars(select(Event).order_by(Event.timestamp)).all()
        # Analyze first so a failure cannot erase the existing derived records.
        detections = [(e, detector.analyze(event_dict(e))) for e in events]
        db.query(Alert).delete()
        db.query(IncidentEvent).delete()
        db.query(Incident).delete()
        alerts: list[Alert] = []
        for e, result in detections:
            if result["findings"] and result["risk_score"] >= 45:
                a = Alert(
                    event_id=e.id,
                    title=result["title"],
                    severity=result["severity"],
                    risk_score=result["risk_score"],
                    classification=result["classification"],
                    rule_hits=json.dumps(result["rule_hits"]),
                    explanation=result["explanation"],
                    mitre_techniques=json.dumps(result["mitre_techniques"]),
                    findings=json.dumps(result["findings"]),
                    risk_explanation=result["risk_explanation"],
                )
                db.add(a)
                alerts.append(a)
        db.flush()
        alerts = list(alerts)
        groups = correlate_events([event_dict(e) for e in events], [alert_dict(a) for a in alerts])
        for n, group in enumerate(groups, start=1):
            highest = max((a["risk_score"] for a in group["alerts"]), default=0)
            sev = "CRITICAL" if highest >= 90 else "HIGH" if highest >= 75 else "MEDIUM"
            incident = Incident(
                incident_code=f"INC-{n:04d}",
                title=group["title"],
                summary=group["summary"],
                severity=sev,
                risk_score=highest,
                risk_explanation=group["risk_explanation"],
            )
            db.add(incident)
            db.flush()
            for ev_id in group["event_db_ids"]:
                db.add(IncidentEvent(incident_id=incident.id, event_id=ev_id))
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def ingest_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    """The single normalization, persistence, detection and correlation path."""
    if not isinstance(records, list) or not records:
        raise ValueError("No event records found")
    if len(records) > 5000:
        raise ValueError("Maximum 5000 records per upload")
    accepted_records = []
    rejected = 0
    for record in records:
        try:
            normalize_record(record, len(accepted_records) + 1)
            accepted_records.append(record)
        except (TypeError, ValueError):
            rejected += 1
    if not accepted_records:
        raise ValueError("No valid event records found")
    created, duplicates = save_events_result(accepted_records)
    detection_error = ""
    try:
        rebuild_alerts_and_incidents()
    except Exception as exc:
        detection_error = str(exc)
    db = SessionLocal()
    try:
        return {
            "accepted": created,
            "rejected": rejected,
            "duplicates": duplicates,
            "alerts_generated": db.query(Alert).count(),
            "incidents_created": db.query(Incident).count(),
            "status": "ingested_with_detection_error" if detection_error else "ingested",
            **({"detection_error": detection_error} if detection_error else {}),
        }
    finally:
        db.close()


windows_collection = WindowsCollectionManager(VBoxCollectionSettings.from_env(), ingest_records)


class WindowsCollectionStart(BaseModel):
    username: str = ""
    password: str = ""


@app.on_event("startup")
def startup() -> None:
    migrate_event_schema(engine)
    db = SessionLocal()
    try:
        needs_seed = db.scalar(select(Event.id).limit(1)) is None
    finally:
        db.close()
    if needs_seed and os.environ.get("CSX_ENABLE_DEMO_DATA", "false").lower() == "true":
        seed_demo_data(save_events)
    rebuild_alerts_and_incidents()


def demo_chain() -> list[dict[str, Any]]:
    db = SessionLocal()
    try:
        events = db.scalars(select(Event).where(Event.event_id.like("EVT-100%"))).all()
        return [{**event_dict(e), "detection": detector.analyze(event_dict(e)), "synthetic": True} for e in events]
    finally:
        db.close()


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "CyberSentinel-X API"}


@app.get("/api/stats")
def stats() -> dict[str, Any]:
    db = SessionLocal()
    try:
        events = db.scalars(select(Event)).all()
        alerts = db.scalars(select(Alert)).all()
        incidents = db.scalars(select(Incident)).all()
        high = sum(1 for a in alerts if a.risk_score >= 75)
        critical = sum(1 for a in alerts if a.risk_score >= 90)
        return {"events": len(events), "alerts": len(alerts), "high_risk": high, "critical": critical, "incidents": len(incidents)}
    finally:
        db.close()


@app.get("/api/events")
def list_events(limit: int = 200) -> list[dict[str, Any]]:
    limit = max(1, min(limit, 5000))
    db = SessionLocal()
    try:
        return [event_dict(e) for e in db.scalars(select(Event).order_by(Event.timestamp.desc()).limit(limit)).all()]
    finally:
        db.close()


@app.get("/api/events/{event_id}")
def get_event(event_id: int) -> dict[str, Any]:
    db = SessionLocal()
    try:
        e = db.get(Event, event_id)
        if not e:
            raise HTTPException(404, "Event not found")
        return event_dict(e)
    finally:
        db.close()


@app.get("/api/alerts")
def list_alerts(limit: int = 200) -> list[dict[str, Any]]:
    limit = max(1, min(limit, 5000))
    db = SessionLocal()
    try:
        return [alert_dict(a) for a in db.scalars(select(Alert).order_by(Alert.risk_score.desc()).limit(limit)).all()]
    finally:
        db.close()


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: int) -> dict[str, Any]:
    db = SessionLocal()
    try:
        a = db.get(Alert, alert_id)
        if not a:
            raise HTTPException(404, "Alert not found")
        return alert_dict(a)
    finally:
        db.close()


@app.get("/api/incidents")
def list_incidents() -> list[dict[str, Any]]:
    db = SessionLocal()
    try:
        return [incident_dict(i) for i in db.scalars(select(Incident).order_by(Incident.risk_score.desc())).all()]
    finally:
        db.close()


@app.get("/api/incidents/{incident_id}")
def get_incident(incident_id: int) -> dict[str, Any]:
    db = SessionLocal()
    try:
        incident = db.get(Incident, incident_id)
        if not incident:
            raise HTTPException(404, "Incident not found")
        event_ids = [x.event_id for x in db.scalars(select(IncidentEvent).where(IncidentEvent.incident_id == incident.id)).all()]
        events = [db.get(Event, x) for x in event_ids]
        event_rows = sorted((event_dict(e) for e in events if e), key=lambda event: (event["timestamp"] or "", event["id"]))
        alerts = db.scalars(select(Alert).where(Alert.event_id.in_(event_ids))).all() if event_ids else []
        alerts_by_event = {alert.event_id: alert_dict(alert) for alert in alerts}
        mappings = [mapping for alert in alerts for mapping in mappings_from_findings(json.loads(alert.findings or "[]"), alert.event_id)]
        technique_ids = sorted({mapping["id"] for mapping in mappings})
        timeline = []
        for event in event_rows:
            alert = alerts_by_event.get(event["id"])
            timeline.append({
                "event": event,
                "alert": alert,
                "techniques": [mapping for mapping in mappings if mapping["event_db_id"] == event["id"]],
                "evidence_ref": {"event_db_id": event["id"], "event_id": event["event_id"], "timestamp": event["timestamp"]},
            })
        source_ips = sorted({str(event["raw_data"].get("event_data", {}).get("IpAddress")) for event in event_rows if event["source"] == "Microsoft-Windows-Security-Auditing" and event["raw_data"].get("event_data", {}).get("IpAddress") not in (None, "", "-")})
        return {
            **incident_dict(incident),
            "affected_computer": event_rows[0]["computer"] if event_rows else "",
            "affected_computers": sorted({event["computer"] for event in event_rows if event["computer"]}),
            "users": sorted({event["user_name"] for event in event_rows if event["user_name"]}),
            "source_ips": source_ips,
            "destination_ips": sorted({event["destination_ip"] for event in event_rows if event["destination_ip"]}),
            "start_timestamp": event_rows[0]["timestamp"] if event_rows else None,
            "end_timestamp": event_rows[-1]["timestamp"] if event_rows else None,
            "event_count": len(event_rows),
            "related_alerts": [alert_dict(alert) for alert in alerts],
            "techniques": [MITRE_CATALOG[key] for key in technique_ids if key in MITRE_CATALOG],
            "technique_mappings": mappings,
            "explanations": [alert.explanation for alert in alerts if alert.explanation],
            "evidence_refs": [
                {"event_db_id": event["id"], "event_id": event["event_id"], "timestamp": event["timestamp"]}
                for event in event_rows
            ],
            "events": event_rows,
            "timeline": timeline,
        }
    finally:
        db.close()


@app.get("/api/timeline")
def timeline() -> list[dict[str, Any]]:
    db = SessionLocal()
    try:
        events = db.scalars(select(Event).order_by(Event.timestamp)).all()
        alerts = {a.event_id: a for a in db.scalars(select(Alert)).all()}
        return [
            {
                **event_dict(e),
                "alert": alert_dict(alerts[e.id]) if e.id in alerts else None,
            }
            for e in events
        ]
    finally:
        db.close()


@app.get("/api/mitre")
def mitre() -> list[dict[str, Any]]:
    return list(MITRE_CATALOG.values())


@app.get("/api/demo/malware-chain")
def malware_chain() -> dict[str, Any]:
    return {
        "synthetic": True,
        "description": "Controlled Windows-style telemetry for a PowerShell-led suspicious activity chain.",
        "events": demo_chain(),
    }


@app.post("/api/events/ingest")
async def ingest(file: UploadFile = File(...)) -> dict[str, Any]:
    name = (file.filename or "").lower()
    if not (name.endswith(".json") or name.endswith(".csv") or name.endswith(".evtx")):
        raise HTTPException(400, "Upload JSON, CSV, or EVTX Windows event logs.")
    content = await file.read()
    try:
        if len(content) > 50 * 1024 * 1024:
            raise ValueError("Maximum upload size is 50 MB")
        if name.endswith(".evtx"):
            with tempfile.NamedTemporaryFile(suffix=".evtx") as temp:
                temp.write(content)
                temp.flush()
                records = parse_evtx(temp.name)
        elif name.endswith(".json"):
            payload = json.loads(content.decode("utf-8-sig"))
            records = payload if isinstance(payload, list) else payload.get("events", []) if isinstance(payload, dict) else []
        else:
            records = list(csv.DictReader(io.StringIO(content.decode("utf-8-sig"))))
        return ingest_records(records)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RuntimeError) as exc:
        raise HTTPException(400, f"Invalid input: {exc}") from exc


@app.get("/api/collection/windows")
def windows_collection_info() -> dict[str, Any]:
    return windows_collection.info()


@app.post("/api/collection/windows/start")
def start_windows_collection(request: WindowsCollectionStart) -> dict[str, str]:
    try:
        return {"job_id": windows_collection.start(request.username, request.password)}
    except CollectionError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.get("/api/collection/windows/status/{job_id}")
def windows_collection_status(job_id: str) -> dict[str, Any]:
    job = windows_collection.status(job_id)
    if not job:
        raise HTTPException(404, "Collection job not found")
    return job


@app.get("/api/rules")
def rules() -> dict[str, Any]:
    return {"pySigma_available": py_sigma_available(), "rules": load_rules()}


@app.get("/api/mitre/navigator")
def mitre_navigator() -> dict[str, Any]:
    db = SessionLocal()
    try:
        ids = sorted({technique for alert in db.scalars(select(Alert)).all() for technique in json.loads(alert.mitre_techniques or "[]") if technique in MITRE_CATALOG})
    finally:
        db.close()
    return {"name": "CyberSentinel-X observed techniques", "version": "4.0", "domain": "enterprise-attack", "description": "Techniques observed by stored detections; not a coverage claim.", "techniques": [{"techniqueID": key, "enabled": True, "score": 1} for key in ids]}


@app.get("/api/reports/incidents/{incident_id}", response_class=PlainTextResponse)
def report(incident_id: int) -> str:
    result = get_incident(incident_id)
    lines = [
        "CYBERSENTINEL-X FORENSIC INVESTIGATION REPORT",
        "=" * 50,
        f"Incident: {result['incident_code']}",
        f"Title: {result['title']}",
        f"Severity: {result['severity']}",
        f"Risk Score: {result['risk_score']}/100",
        f"Status: {result['status']}",
        "",
        "Summary",
        result["summary"],
        "",
        "Timeline",
    ]
    for e in result["events"]:
        lines.append(f"- event_db_id={e['id']} event_id={e['event_id']} | {e['timestamp']} | {e['event_type']} | {e['process_name']} | {e['command_line']}")
    return "\n".join(lines)
