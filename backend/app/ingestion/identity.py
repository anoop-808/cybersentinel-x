import hashlib
import json
from typing import Any


def event_fingerprint(event: dict[str, Any], original: dict[str, Any]) -> str:
    """Return a deterministic identity without treating distinct telemetry as equal."""
    computer = event["computer"]
    channel = event.get("channel", "")
    provider = event["source"]
    record_id = event.get("record_id", "")
    if record_id:
        identity = [computer, channel, provider, record_id]
    else:
        payload = json.dumps(original, sort_keys=True, separators=(",", ":"), default=str)
        identity = [computer, channel, provider, event["event_id"], event["timestamp"].isoformat(), hashlib.sha256(payload.encode()).hexdigest()]
    return hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()
