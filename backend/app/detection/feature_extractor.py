"""Lightweight feature extractor for Windows telemetry events.

Extracts features from normalized event fields for use with the
BaselineNBClassifier. Does NOT use ground-truth labels as features.

Supported fields (from normalized schema):
- event_type
- event_id
- process_name
- parent_process
- command_line
- source and channel
- destination_ip
- destination_port
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any


FEATURE_SCHEMA_VERSION = "v2.0.0"
# Stable order; account and host identity are deliberately excluded to avoid leakage.
FEATURE_FIELDS = ("source", "channel", "event_type", "event_id", "process_name", "parent_process", "command_line", "destination_ip", "destination_port")


def tokenize(text: str) -> list[str]:
    """Tokenize a string into lowercase alphanumeric tokens.

    Uses the same tokenizer as BaselineNBClassifier for compatibility.
    """
    return re.findall(r"[a-z0-9_.:-]+", text.lower())


def extract_features(event: dict[str, Any]) -> dict[str, Any]:
    """Extract feature dict from a normalized event.

    Features are based on available event fields only.
    The ground-truth label is intentionally NOT included.

    Returns dict with feature names as keys and token counts as values.
    """
    tokens = tokenize(feature_text(event))

    # Return feature counts (vocabulary -> count)
    return dict(Counter(tokens))


def feature_text(event: dict[str, Any]) -> str:
    """Return deterministic model text without labels, hosts, accounts, or raw evidence."""
    return " ".join(str(event[field]) for field in FEATURE_FIELDS if event.get(field) not in (None, ""))


def extract_single_feature(event: dict[str, Any], feature_name: str) -> str | None:
    """Extract a single named feature from an event.

    Useful for simple on/off features.

    Returns the field value as string, or None if not available.
    """
    field_map = {
        "event_type": "event_type",
        "event_id": "event_id",
        "process_name": "process_name",
        "parent_process": "parent_process",
        "command_line": "command_line",
        "source": "source",
        "channel": "channel",
        "destination_ip": "destination_ip",
        "destination_port": "destination_port",
    }

    field_key = feature_name.lower()
    if field_key not in field_map:
        return None

    value = event.get(field_map[field_key])
    if value is None:
        return None

    return str(value)


def build_vocabulary_from_events(events: list[dict[str, Any]]) -> set[str]:
    """Build a vocabulary set from a list of events.

    Used for initializing or checking BaselineNBClassifier vocabulary.
    """
    vocab: set[str] = set()
    for event in events:
        features = extract_features(event)
        vocab.update(features.keys())
    return vocab
