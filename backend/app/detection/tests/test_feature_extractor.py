"""Dedicated tests for feature_extractor.py module.

Verifies feature extraction compatibility with BaselineNBClassifier
and ground-truth label exclusion.
"""

import pytest

from app.detection.feature_extractor import extract_features, extract_single_feature, build_vocabulary_from_events


# ---- Correct extraction of basic fields ----

def test_extract_process_name():
    """Extraction of process name from event - tokens include dots."""
    event = {"process_name": "powershell.exe", "label": "malicious"}
    features = extract_features(event)
    assert "powershell.exe" in features  # tokenizer keeps . in token


def test_extract_parent_process():
    """Extraction of parent process field."""
    event = {"parent_process": "winword.exe", "label": "malicious"}
    features = extract_features(event)
    assert "winword.exe" in features


def test_extract_command_line():
    """Extraction of command line field."""
    event = {"command_line": "-EncodedCommand abc", "label": "malicious"}
    features = extract_features(event)
    assert "-encodedcommand" in features


def test_extract_event_id():
    """Extraction of event ID field."""
    event = {"event_id": "4688", "label": "benign"}
    features = extract_features(event)
    assert "4688" in features


def test_extract_event_type():
    """Extraction of event type field."""
    event = {"event_type": "ProcessCreation", "label": "benign"}
    features = extract_features(event)
    assert "processcreation" in features


def test_extract_user_is_excluded_to_prevent_identity_leakage():
    event = {"user_name": "admin", "label": "benign"}
    features = extract_features(event)
    assert "admin" not in features


def test_extract_host_is_excluded_to_prevent_identity_leakage():
    event = {"computer": "WIN-1", "label": "benign"}
    features = extract_features(event)
    assert "win-1" not in features


def test_extract_destination_ip():
    """Extraction of destination IP field."""
    event = {"destination_ip": "10.0.0.5", "label": "malicious"}
    features = extract_features(event)
    assert "10.0.0.5" in features


def test_extract_destination_port():
    """Extraction of destination port field."""
    event = {"destination_port": "443", "label": "malicious"}
    features = extract_features(event)
    assert "443" in features


# ---- Missing-field handling ----

def test_missing_process_name():
    """Missing process_name does not cause error."""
    event = {"event_type": "ProcessCreation", "label": "benign"}
    features = extract_features(event)
    assert features != {}


def test_multiple_missing_fields():
    """Several missing fields are handled gracefully."""
    event = {}
    features = extract_features(event)
    assert features == {}


# ---- Ground-truth labels never enter prediction features ----

def test_label_not_in_features():
    """Ground-truth label is excluded from features."""
    event = {"label": "malicious", "process_name": "powershell.exe"}
    features = extract_features(event)
    # The token "malicious" should NOT appear in features
    assert "malicious" not in features


def test_label_excluded_even_when_only_field():
    """Even if label is the only textual field, it's excluded."""
    event = {"label": "benign"}
    features = extract_features(event)
    assert features == {}


# ---- Single feature extraction ----

def test_extract_single_event_type():
    """Extract a single named feature: event_type."""
    event = {"event_type": "PowerShell", "label": "malicious"}
    result = extract_single_feature(event, "event_type")
    assert result == "PowerShell"


def test_extract_single_destination_ip():
    """Extract a single named feature: destination_ip."""
    event = {"destination_ip": "1.2.3.4", "label": "malicious"}
    result = extract_single_feature(event, "destination_ip")
    assert result == "1.2.3.4"


def test_extract_single_unsupported_feature():
    """Unsupported feature name returns None."""
    event = {"process_name": "powershell.exe"}
    result = extract_single_feature(event, "unknown_field")
    assert result is None


def test_extract_single_missing_field():
    """Missing field returns None."""
    event = {}
    result = extract_single_feature(event, "process_name")
    assert result is None


# ---- Vocabulary building ----

def test_build_vocabulary_from_events():
    """Build vocabulary set from a list of events."""
    events = [
        {"process_name": "powershell.exe", "label": "malicious"},
        {"process_name": "cmd.exe", "label": "benign"},
    ]
    vocab = build_vocabulary_from_events(events)
    assert "powershell.exe" in vocab
    assert "cmd.exe" in vocab
