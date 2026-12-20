from datetime import datetime


WINDOW_SECONDS = 600


def correlate_events(events: list[dict], alerts: list[dict]) -> list[dict]:
    """Group time-near, same-host detections; unalerted events join only by shared entity."""
    alert_by_event = {alert["event_id"]: alert for alert in alerts}
    groups: list[dict] = []
    current = None
    for event in sorted(events, key=lambda item: item.get("timestamp") or ""):
        if not event.get("timestamp"):
            continue
        stamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
        alert = alert_by_event.get(event.get("id"))
        if not alert:
            if current and _related(event, current) and (stamp - current["end"]).total_seconds() <= WINDOW_SECONDS:
                current["events"].append(event)
                current["end"] = stamp
            continue
        if current and _can_join(event, stamp, current):
            current["events"].append(event)
            current["alerts"].append(alert)
            current["end"] = stamp
            continue
        if current:
            groups.append(_build_group(current))
        current = {"events": [event], "alerts": [alert], "start": stamp, "end": stamp, "computer": event.get("computer", "")}
    if current:
        groups.append(_build_group(current))
    return groups


def _can_join(event: dict, stamp: datetime, group: dict) -> bool:
    return event.get("computer") == group["computer"] and 0 <= (stamp - group["end"]).total_seconds() <= WINDOW_SECONDS


def _related(event: dict, group: dict) -> bool:
    if event.get("computer") != group["computer"]:
        return False
    return any(event.get(key) and any(event.get(key) == related.get(key) for related in group["events"]) for key in ("process_id", "logon_id", "user_name"))


def _build_group(group: dict) -> dict:
    max_risk = max((a["risk_score"] for a in group["alerts"]), default=0)
    title = "Correlated suspicious activity"
    if any(any("PowerShell" in hit for hit in a.get("rule_hits", [])) for a in group["alerts"]):
        title = "Potential PowerShell-led intrusion sequence"
    explanation = "; ".join(alert.get("risk_explanation") or alert.get("explanation", "") for alert in group["alerts"] if alert.get("risk_explanation") or alert.get("explanation"))
    return {
        "title": title,
        "summary": (
            f"Correlated {len(group['events'])} events on {group['computer']} between "
            f"{group['start'].isoformat()} and {group['end'].isoformat()}. "
            f"Highest observed risk was {max_risk}/100."
        ),
        "risk_explanation": f"Incident risk is the highest event risk ({max_risk}/100). {explanation}".strip(),
        "alerts": group["alerts"],
        "findings": [finding for alert in group["alerts"] for finding in alert.get("findings", [])],
        "event_db_ids": [e["id"] for e in group["events"]],
    }
