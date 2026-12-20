# sigma_adapter.py - Configurable Sigma-driven detection system
#
# Provides field-aware Sigma matching with proper modifier handling,
# selection semantics (1-of/all-of), AND/OR linking, and relaxed metadata validation.
#
# Key components:
# - FIELD_MAP: Maps Sigma field names to CyberSentinel-X normalized event fields
# - load_rules(): Load curated YAML Sigma rules from configurable directory
# - parse_with_pysigma(): pySigma structural validation
# - _evaluate_selections(): Event matching with selection/1-of/all-of conditions and modifiers
# - match_rules(): Main entry point for rule evaluation
# - detect_with_legacy(): Backward-compatibility layer
# - py_sigma_available(): Check if pySigma is available
# - /api/rules endpoint support
# - Validation warnings collector

from pathlib import Path
from typing import Any, Optional, cast

import yaml

# Collect validation warnings from rule loading (separate from Python warnings module)
_validation_warnings: list[str] = []

# Check if pySigma is available
pySigma_available: bool = True  # Will be set based on import success
try:
    import sigma  # noqa: F401
    # sigma is available
    pySigma_available = True
except ImportError:
    pySigma_available = False


def py_sigma_available() -> bool:
    """Check whether pySigma is installed and importable.

    Returns
    -------
    bool
        ``True`` if pySigma is available.
    """
    try:
        import sigma  # noqa: F401
        return True
    except ImportError:
        return False


# YAML safe loader that handles multi-document streams separated by ``---``
def _load_yaml_multi(path: Path) -> list[dict[str, Any]]:
    """Load YAML file, supporting multiple documents separated by ``---``.

    Returns a list of parsed dicts (one per document).
    """
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()
    documents = list(yaml.safe_load_all(content))
    # Filter out None entries (documents before the first ``---``)
    return [doc for doc in documents if isinstance(doc, dict)]


# Provide accessor for collected warnings
def get_validation_warnings() -> list[str]:
    """Return collected validation warnings from rule loading.

    Returns
    -------
    list[str]
        List of warning messages.
    """
    return _validation_warnings.copy()


def reset_validation_warnings() -> None:
    """Reset the collected validation warnings collector."""
    global _validation_warnings
    _validation_warnings = []


# ---------------------------------------------------------------------------
# Phase 1 — Metadata validation (relaxed)
# ---------------------------------------------------------------------------

# Required metadata fields (relaxed: only title and detection required;
# condition is part of the Sigma detection structure, validated by pySigma)
REQUIRED_METADATA_FIELDS: set[str] = {"title", "detection"}

# Supported modifier names for string matching
SUPPORTED_MODIFIERS: set[str] = {"contains", "startswith", "endswith", "regex"}

# Note: "condition" is part of the Sigma detection structure,
# validated by pySigma during parsing. Metadata validation here is
# intentionally relaxed per Sigma spec.


# ---------------------------------------------------------------------------
# Phase 2 — Configurable Sigma rule loading
# ---------------------------------------------------------------------------


def load_rules(directory: Optional[Path] = None) -> list[dict[str, Any]]:
    """Load curated YAML Sigma rules from a configurable directory.

    Scans ``directory`` (default: ``backend/data/sigma``) for ``*.yml`` and
    ``*.yaml`` files.  Validates each rule's required metadata, detects
    duplicate ``id`` values, and skips malformed entries with a warning.

    Returns
    -------
    list[dict[str, Any]]
        List of valid rule dicts ready for pySigma parsing.
    """
    scan_dir = directory or Path(__file__).resolve().parents[2] / "data" / "sigma"
    if not scan_dir.is_dir():
        return []

    rules: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for yaml_file in sorted(scan_dir.glob("*.yml")) + sorted(scan_dir.glob("*.yaml")):
        try:
            rule_dicts = _load_yaml_multi(yaml_file)
        except Exception as exc:
            _validation_warnings.append(f"Failed to parse {yaml_file.name}: {exc}")
            continue

        # Each document in a multi-document YAML file is a separate rule
        for rule in rule_dicts:
            # Validate required metadata (relaxed)
            is_valid, issues = _validate_rule_metadata(rule)
            if not is_valid:
                _validation_warnings.append(
                    f"Rule '{rule.get('title', '<unknown>')}': {', '.join(issues)}"
                )
                continue

            rule_id = rule.get("id") or "<unknown>"
            if rule_id in seen_ids:
                _validation_warnings.append(f"Duplicate Sigma rule ID: {rule_id}")
                continue
            seen_ids.add(rule_id)

            rules.append(rule)

    return rules


def _validate_rule_metadata(rule: dict[str, Any]) -> tuple[bool, list[str]]:
    """Validate a Sigma rule's metadata structure.

    Only require ``title`` and ``detection``.
    ``condition`` is part of the Sigma detection structure,
    validated by pySigma during parsing.
    ``id`` is optional (must be non-empty if present).
    ``level`` and ``tags`` are optional.

    Returns
    -------
    tuple[bool, list[str]]
        ``(is_valid, issues)`` where ``issues`` lists any problems found.
    """
    issues: list[str] = []

    # Check required fields (relaxed): only title and detection
    if "title" not in rule or not rule["title"]:
        issues.append("missing required field: title")
    if "detection" not in rule or not isinstance(rule["detection"], dict):
        issues.append("missing or invalid required field: detection")

    # Check id if present
    if "id" in rule and rule["id"]:
        if not isinstance(rule["id"], str) or not rule["id"].strip():
            issues.append("id must be a non-empty string if present")

    return len(issues) == 0, issues


# ---------------------------------------------------------------------------
# Phase 3 — pySigma parsing
# ---------------------------------------------------------------------------


def parse_with_pysigma(rule: dict[str, Any]) -> dict[str, Any]:
    """Parse a Sigma rule dict using pySigma for structural validation.

    Returns a dict with parsed sigma_condition and related objects.
    Raises ValueError if pySigma rejects the rule.

    Parameters
    ----------
    rule : dict
        A Sigma rule dict with at minimum ``title``, ``detection``, ``condition``.

    Returns
    -------
    dict
        Parsed structure containing ``sigma_condition`` and derived attributes.
    """
    from sigma.rule import SigmaRule

    try:
        sigma_rule: SigmaRule = SigmaRule.from_dict(rule)
    except Exception as exc:
        raise ValueError(
            f"pySigma rejected rule '{rule.get('title', '<unknown>')}': {exc}"
        ) from exc

    # Extract the sigma_condition object
    sigma_condition = sigma_rule.detection.parsed_condition[0]  # type: ignore[attr-defined]

    return {
        "sigma_condition": sigma_condition,
        "sigma_rule": sigma_rule,
    }


# ---------------------------------------------------------------------------
# Phase 4 — Field-aware event evaluation
# ---------------------------------------------------------------------------

FIELD_MAP: dict[str, str] = {
    "image": "process_name",
    "commandline": "command_line",
    "parentimage": "parent_process",
    "processid": "process_id",
    "eventid": "event_id",
    "user": "user_name",
    "computer": "computer",
    "destination_ip": "destination_ip",
    "destination_port": "destination_port",
}


def _event_field_value(event_fields: dict[str, str], sigma_field: str) -> tuple[str, bool]:
    """Map a Sigma field name to an event field value.

    Uses ``FIELD_MAP`` for known mappings; falls back to loose key matching.
    Preserves unmapped original event fields.

    Parameters
    ----------
    event_fields : dict[str, str]
        Output of ``_build_event_text()``.
    sigma_field : str
        The Sigma field name (e.g. ``"Image"``).

    Returns
    -------
    tuple[str, bool]
        ``(value, found)`` where ``found`` is ``True`` if the field was mapped.
    """
    # Try normalized (lowercase) mapping first
    mapped = FIELD_MAP.get(sigma_field.lower())
    if mapped and mapped in event_fields:
        return event_fields[mapped], True

    # Fallback: loose key matching (case-insensitive)
    sigma_lower = sigma_field.lower()
    for key, val in event_fields.items():
        if key.lower() == sigma_lower:
            return val, True

    # Not found
    return "", False


def _build_event_text(event: dict[str, Any]) -> dict[str, str]:
    """Normalize an incoming event into a dict of field -> lowercase string.

    Controlled normalized event fixtures are expected to provide these keys:
    process_name, command_line, parent_process, process_id, event_id,
    user_name, computer, destination_ip.

    Returns
    -------
    dict[str, str]
        Lowercased field values.
    """
    return {
        "process_name": str(event.get("process_name", "")).lower(),
        "command_line": str(event.get("command_line", "")).lower(),
        "parent_process": str(event.get("parent_process", "")).lower(),
        "process_id": str(event.get("process_id", "")).lower(),
        "event_id": str(event.get("event_id", "")).lower(),
        "user_name": str(event.get("user_name", "")).lower(),
        "computer": str(event.get("computer", "")).lower(),
        "destination_ip": str(event.get("destination_ip", "")).lower(),
        "destination_port": str(event.get("destination_port", "")).lower(),
    }


# Modifier handling - extract plain string from SigmaString objects,
# filtering out wildcard marker strings like <SpecialChars.WILDCARD_MULTI: 1>
def _strip_sigma_wildcards(val: Any) -> str:
    """Convert a Sigma value to plain string, filtering wildcard markers.

    SigmaString objects contain parts like ['powershell', '<SpecialChars.WILDCARD_MULTI: 1>'].
    This function filters out the wildcard marker strings and joins the rest.

    Parameters
    ----------
    val : Any
        The Sigma value, potentially a SigmaString object.

    Returns
    -------
    str
        Plain lowercase string with wildcards stripped.
    """
    if hasattr(val, "original") and val.original:
        # original is a list; filter out the wildcard marker strings
        plain_parts = [part for part in val.original if not "<SpecialChars" in str(part)]
        if plain_parts:
            return "".join(plain_parts).lower()

    # Fallback: convert to string and strip any wildcard markers
    s_str = str(val).lower()
    s_str = s_str.replace("*", "").replace("<SpecialChars", "").replace(">", "")
    return s_str


# ---------------------------------------------------------------------------
# Phase 5 — Selection semantics evaluation
# ---------------------------------------------------------------------------


def is_one_of_condition(condition) -> bool:
    """Check whether the Sigma condition denotes a 1-of (OR) pattern.

    Handles both string and list formats for the condition.

    Parameters
    ----------
    condition : str or list[str]
        The condition from pySigma, e.g. ``'1 of selection'`` or ``['1 of selection']``.

    Returns
    -------
    bool
        ``True`` if the condition is ``1 of``-style.
    """
    # Normalize to list if string
    if isinstance(condition, str):
        condition = [condition]
    if not condition:
        return False
    return condition[0].startswith("1 of")


def is_all_of_condition(condition) -> bool:
    """Check whether the Sigma condition denotes an all-of (AND) pattern.

    Parameters
    ----------
    condition : str or list[str]
        The condition from pySigma.

    Returns
    -------
    bool
        ``True`` if the condition is ``all of``-style.
    """
    # Normalize to list if string
    if isinstance(condition, str):
        condition = [condition]
    if not condition:
        return False
    return condition[0].startswith("all of")


def _mod_name(mod: Any) -> str:
    """Extract the short modifier name from a Sigma modifier object.

    Sigma modifier classes have ``__name__`` like ``SigmaStartswithModifier``.
    This function strips the ``Sigma`` prefix and returns the short name
    used by the matching code (e.g. ``"startswith"``, ``"contains"``).

    Parameters
    ----------
    mod : Any
        A Sigma modifier object.

    Returns
    -------
    str
        The short modifier name, or ``"exact"`` if unable to determine.
    """
    if not hasattr(mod, "__name__"):
        return "exact"
    name = mod.__name__.lower()
    # Strip the ``Sigma`` prefix
    if name.startswith("sigma"):
        name = name[5:]
    # Handle cases like ``startswithmodifier`` -> ``startswith``
    # by checking if the name ends with a known modifier suffix
    for suffix in ("modifier", "match"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return name




# ---------------------------------------------------------------------------
# Phase 3b — Logsource compatibility checking
# ---------------------------------------------------------------------------

def _check_logsource(rule: dict[str, Any], event: dict[str, Any]) -> bool:
    """Check if a rule's logsource is compatible with an event.

    Supports Windows product, category, and service matching.
    Returns True if the rule's logsource matches the event type.
    If no logsource is specified in the rule, returns True (no filter).
    """
    rule_ls = rule.get("logsource", {})
    if not rule_ls:
        return True  # No logsource filter, rule applies to all event types

    # Safely get _metadata fields; default to empty string if missing
    # If _metadata is not present (legacy events), the check passes
    meta = event.get("_metadata")
    if meta is None:
        return True
    event_product = meta.get("product", "")
    event_category = meta.get("category", "")
    event_service = meta.get("service", "")
    # Check product match
    rule_product = rule_ls.get("product", "").lower()
    if rule_product and event_product.lower() != rule_product:
        return False

    # Check category match
    rule_category = rule_ls.get("category", "").lower()
    if rule_category and event_category.lower() != rule_category:
        return False

    # Check service match (optional)
    rule_service = rule_ls.get("service", "").lower()
    if rule_service and event_service.lower() != rule_service:
        return False

    return True

def _evaluate_selections(
    parsed: dict[str, Any],
    event_fields: dict[str, str],
) -> bool:
    """Evaluate a parsed Sigma rule against *event_fields*.

    This function navigates the pySigma object structure to extract the
    SigmaDetectionItems and evaluate them against the event field values.

    Handles the following condition types (Sigma grammar):
    - ``condition: selection``       → every selection item must match (AND via item_linking)
    - ``condition: 1 of selection``  → at least one selection item must match (OR)
    - ``condition: all of selection`` → every selection item must match

    Parameters
    ----------
    parsed : dict
        The full parsed dict returned by ``parse_with_pysigma()``.
    event_fields : dict[str, str]
        The output of ``_build_event_text()`` — a dict of normalized field names
        to their lowercase string values.

    Returns
    -------
    bool
        ``True`` if the event satisfies the Sigma condition.
    """
    # Navigate pySigma structure:
    # parsed["sigma_condition"] → SigmaCondition object
    # sigma_condition.condition → ['selection'] or similar
    # sigma_condition.detections → SigmaDetections object
    # SigmaDetection.detection_items → [SigmaDetectionItem, ...]
    # SigmaDetection.item_linking → ConditionAND / ConditionOR
    # SigmaDetectionItem.field, .value, .modifiers, .negated

    sigma_condition = parsed.get("sigma_condition")
    condition: list[str] = []
    if sigma_condition is not None:
        if hasattr(sigma_condition, "condition"):
            condition = sigma_condition.condition  # type: ignore[assignment]
        elif isinstance(sigma_condition, dict):
            condition = sigma_condition.get("condition", [])  # type: ignore[arg-type]
    else:
        # Fallback for non-pySigma (basic struct)
        condition = parsed.get("parsed_condition", {}).get("condition", [])

    if not condition:
        return False

    # Get the detections dict
    detections_obj = None
    if sigma_condition is not None and hasattr(sigma_condition, "detections"):
        detections_obj = sigma_condition.detections  # type: ignore[attr-defined]
    elif isinstance(parsed.get("parsed_condition"), dict):
        detections_obj = parsed["parsed_condition"].get("detections", {})

    # Extract the inner detections dict from SigmaDetections
    inner_detections: dict[str, Any] = {}
    if detections_obj is not None:
        if hasattr(detections_obj, "detections"):
            inner_detections = detections_obj.detections  # type: ignore[attr-defined]
        elif isinstance(detections_obj, dict):
            inner_detections = detections_obj

    # Determine linking mode: 1-of, all-of, or plain selection
    is_one_of = is_one_of_condition(condition)
    is_all_of = is_all_of_condition(condition)

    if isinstance(inner_detections, dict):
        if is_one_of or is_all_of:
            # For 1-of/all-of, collect detection items from all selection keys
            detection_items: list[Any] = []
            item_linking = None
            for key, sel in inner_detections.items():
                if hasattr(sel, "detection_items"):
                    # sel is a SigmaDetection; extend with its items
                    try:
                        detection_items.extend(sel.detection_items)  # type: ignore[attr-extend]
                    except Exception:
                        pass
                # Track item_linking from the first item that has it
                if (
                    item_linking is None
                    and hasattr(sel, "item_linking")
                    and sel.item_linking is not None
                ):
                    try:
                        item_linking = sel.item_linking  # type: ignore[attr-assign]
                    except Exception:
                        pass
        else:
            # Try common selection keys; fall back to first key
            selection = None
            all_keys = [
                "selection",
                "1 of selection",
                "all of selection",
            ] + list(inner_detections.keys())
            for key in all_keys:
                candidate = inner_detections.get(key)
                if candidate is not None:
                    selection = candidate
                    break
            if selection is None and isinstance(inner_detections, dict) and inner_detections:
                selection = list(inner_detections.values())[0]

            # Extract detection items from the selected selection
            detection_items: list[Any] = []
            if hasattr(selection, "detection_items"):
                detection_items = selection.detection_items  # type: ignore[attr-defined]
            elif isinstance(selection, dict):
                detection_items = selection.get("detection_items", [])

    # If we're in 1-of or all-of mode and have collected items, item_linking
    # was tracked above; otherwise default to AND (all must match)
    if "item_linking" not in locals() and not (is_one_of or is_all_of):
        # For plain selection conditions, try to get item_linking from the selection
        item_linking = None
        if "selection" in dir():
            pass  # selection was already extracted above

    # Determine linking from pySigma's item_linking attribute
    # ConditionOR → 1-of (at least one), ConditionAND → all must match
    is_or = False
    if "item_linking" in locals() and item_linking is not None:
        linking_name = getattr(item_linking, "__name__", str(item_linking))
        is_or = "OR" in linking_name.upper()

    # Evaluate each detection item against the event fields
    item_results: list[bool] = []
    for item in detection_items:
        # Handle both SigmaDetectionItem objects and plain dicts
        if not isinstance(item, dict):
            field = getattr(item, "field", "")
            values = getattr(item, "value", [])
            modifiers = getattr(item, "modifiers", [])
            negated = getattr(item, "negated", False)
        else:
            field = item.get("field", "")
            values = item.get("value", [])
            modifiers = item.get("modifiers", [])
            negated = item.get("negated", False)

        # Convert SigmaString objects to plain strings, stripping wildcards
        str_values: list[str] = []
        for v in values:
            # Handle SigmaRegularExpression objects (has 'regexp' attribute)
            if hasattr(v, "regexp"):
                regexp_str = _strip_sigma_wildcards(v.regexp)
                str_values.append(regexp_str)
            # Handle SigmaString objects (has 'original' attribute which is a list)
            elif hasattr(v, "original"):
                # original is a list like ['powershell', '<SpecialChars.WILDCARD_MULTI: 1>']
                # Filter out the wildcard marker strings and join the rest
                plain_parts = [part for part in v.original if not "<SpecialChars" in str(part)]
                if plain_parts:
                    str_values.append("".join(plain_parts).lower())
                else:
                    # Fallback: strip wildcard markers from str(v)
                    str_values.append(_strip_sigma_wildcards(v))
            elif hasattr(v, "value") and v.value is not None:
                str_values.append(str(v.value).lower())
            elif isinstance(v, str):
                str_values.append(v.lower())
            else:
                # Fallback: convert to string and strip any wildcard markers
                str_values.append(_strip_sigma_wildcards(v))

        # Extract modifier name from Sigma modifier objects
        modifier = "exact"
        all_match = False  # Track if |all modifier is present
        for mod in modifiers:
            # Sigma modifier objects have __name__ attribute with the modifier name
            if hasattr(mod, "__name__"):
                mod_name = _mod_name(mod)
                # Check for SigmaAllModifier (|all suffix)
                if mod_name == "all":
                    all_match = True
                modifier = mod_name
                break
            elif isinstance(mod, str):
                modifier = mod.lower()
                # Check for SigmaAllModifier
                if modifier == "all":
                    all_match = True
                break

        # Get the mapped event field value using field-aware matching
        event_val, found = _event_field_value(event_fields, field)

        if not found:
            # Field not found in event — this specific item fails
            item_results.append(False)
            continue

        # Apply the modifier check
        # Determine if AND logic is needed:
        # - |all modifier present → AND logic for multiple values
        # - default → OR logic for multiple values within a field
        use_and = all_match

        if use_and:
            # AND logic: all values / modifiers must match
            result = True
            for val_str in str_values:
                if modifier == "contains":
                    result = result and (val_str in event_val)
                elif modifier == "startswith":
                    result = result and event_val.startswith(val_str)
                elif modifier == "endswith":
                    result = result and event_val.endswith(val_str)
                elif modifier in ("regex", "regularexpression"):
                    import re

                    try:
                        result = result and bool(re.search(val_str, event_val))
                    except re.error:
                        result = False
                else:  # exact
                    result = result and (val_str == event_val or val_str in event_val)
        else:
            # OR logic: any value / modifier match suffices
            result = False
            for val_str in str_values:
                if modifier == "contains":
                    result = result or (val_str in event_val)
                elif modifier == "startswith":
                    result = result or event_val.startswith(val_str)
                elif modifier == "endswith":
                    result = result or event_val.endswith(val_str)
                elif modifier in ("regex", "regularexpression"):
                    import re

                    try:
                        result = result or bool(re.search(val_str, event_val))
                    except re.error:
                        pass
                else:  # exact
                    result = result or (val_str == event_val or val_str in event_val)

        # For AND linking (default), all modifier checks must pass
        # For OR linking (1-of), any one item's result suffices
        item_results.append(result)

    # Apply linking logic
    if is_one_of_condition(condition):
        # 1-of: at least one selection item must match
        return any(item_results) if item_results else False
    else:
        # Default (selection / all of): all selection items must match (AND)
        return all(item_results) if item_results else False


# ---------------------------------------------------------------------------
# Phase 6 — Main entry point: match_rules
# ---------------------------------------------------------------------------


def match_rules(
    event: dict[str, Any],
    rules: Optional[list[dict[str, Any]]] = None,
) -> list[dict[str, Any]]:
    """Evaluate an incoming *event* against curated Sigma rules.

    Uses pySigma for parsing/validation and the internal event‑evaluation
    adapter for matching.  Returns one dict per matching rule containing
    rule metadata and provenance information.

    Parameters
    ----------
    event : dict
        A CyberSentinel-X normalized event dict (same shape as produced by
        ``ingestion.normalizer``).
    rules : list of dict, optional
        Pre‑loaded rule dicts.  If ``None``, rules are loaded via
        ``load_rules()``.

    Returns
    -------
    list[dict[str, Any]]
        Each entry has keys ``name``, ``id``, ``level``, ``tags``,
        ``source`` and ``provenance`` (``id``, ``status``, ``description``).
    """
    if rules is None:
        rules = load_rules()

    # Validate rules metadata before attempting pySigma parsing
    valid_rules: list[dict[str, Any]] = []

    for rule in rules:
        is_valid, issues = _validate_rule_metadata(rule)
        rule_id = rule.get("id") or "<unknown>"

        if not is_valid:
            _validation_warnings.append(
                f"Rule '{rule.get('title', '<unknown>')}': {', '.join(issues)}"
            )
            continue

        if rule_id in [r.get("id") or "<unknown>" for r in valid_rules]:
            _validation_warnings.append(f"Duplicate Sigma rule ID: {rule_id}")
            continue

        valid_rules.append(rule)

    matches: list[dict[str, Any]] = []

    for rule in valid_rules:
        # Parse with pySigma for structural validation
        try:
            parsed = parse_with_pysigma(rule)
        except ValueError:
            # pySigma rejected the rule — skip it
            _validation_warnings.append(
                f"pySigma validation failed for rule '{rule.get('title', '<unknown>')}'"
            )
            continue

        # Check logsource compatibility first
        logsource_ok = _check_logsource(rule, event)
        if not logsource_ok:
            continue

        # Evaluate the event against the rule
        try:
            event_fields = _build_event_text(event)
            matched = _evaluate_selections(parsed, event_fields)
        except Exception as exc:
            # Evaluation error — skip this rule
            _validation_warnings.append(
                f"Evaluation error for rule '{rule.get('title', '<unknown>')}': {exc}"
            )
            continue

        if matched:
            matched_fields = {}
            for selection in rule["detection"].values():
                if isinstance(selection, dict):
                    for field in selection:
                        field_name = field.split("|", 1)[0]
                        value, found = _event_field_value(event_fields, field_name)
                        if found:
                            matched_fields[field_name] = value
            provenance: dict[str, Any] = {
                "id": rule.get("id", ""),
                "status": rule.get("status", "unknown"),
                "description": rule.get("description", ""),
            }
            entry: dict[str, Any] = {
                "name": rule.get("title", "<unknown>"),
                "id": rule.get("id", ""),
                "level": rule.get("level", ""),
                "tags": rule.get("tags", []),
                "source": "Sigma",
                "provenance": provenance,
                "matched_fields": matched_fields,
                "evidence": rule.get("description", "Sigma selection matched normalized event fields."),
            }
            matches.append(entry)

    return matches


# ---------------------------------------------------------------------------
# Phase 7 — Legacy compatibility layer
# ---------------------------------------------------------------------------


def detect_with_legacy(
    event: dict[str, Any], legacy_rules: Optional[list[dict[str, Any]]] = None
) -> dict[str, Any]:
    """Evaluate an event against legacy Python-based detection rules.

    Kept for backward compatibility; new code should prefer
    ``match_rules()`` with Sigma-driven rules.

    Parameters
    ----------
    event : dict
        A CyberSentinel-X normalized event dict.
    legacy_rules : list of dict, optional
        Legacy Python rule dicts.  If ``None``, no legacy evaluation is performed.

    Returns
    -------
    dict
        A dict with keys ``legacy_hits``, ``sigma_matches``, and ``rule_hits``.
    """
    if legacy_rules is None:
        legacy_rules = []

    # Simple legacy evaluation — check if any rule's condition matches
    legacy_hits: list[dict[str, Any]] = []

    for rule in legacy_rules:
        # Basic legacy check: look for keyword matches in command_line
        detection = rule.get("detection", {})
        condition = detection.get("condition", "")
        selection = detection.get("selection", {})

        # Quick heuristic: if condition is 'selection' and selection has values
        if condition == "selection" and isinstance(selection, dict):
            # Check if the value appears in the event's command_line
            command_line = event.get("command_line", "")
            for field, value in selection.items():
                if isinstance(value, str) and value.lower() in command_line.lower():
                    provenance = rule.get("provenance", {})
                    entry = {
                        "name": rule.get("title", "<unknown>"),
                        "id": rule.get("id", ""),
                        "level": rule.get("level", ""),
                        "tags": rule.get("tags", []),
                        "source": "Legacy Python rule",
                        "provenance": provenance,
                    }
                    legacy_hits.append(entry)
                    break

        # Handle '1 of' or 'all of' conditions if present
        elif "1 of" in str(condition).lower() or "all of" in str(condition).lower():
            # Simplified: just check if any selection field value matches
            selection = detection.get("selection", {})
            if isinstance(selection, dict):
                for field, value in selection.items():
                    command_line = event.get("command_line", "")
                    if isinstance(value, str) and value.lower() in command_line.lower():
                        provenance = rule.get("provenance", {})
                        entry = {
                            "name": rule.get("title", "<unknown>"),
                            "id": rule.get("id", ""),
                            "level": rule.get("level", ""),
                            "tags": rule.get("tags", []),
                            "source": "Legacy Python rule",
                            "provenance": provenance,
                        }
                        legacy_hits.append(entry)
                        break

    # Sigma matches from the curated rules
    sigma_matches: list[dict[str, Any]] = match_rules(event)

    # Rule hits from the legacy rules
    rule_hits: list[str] = [h.get("name", "") for h in legacy_hits]

    return {
        "legacy_hits": legacy_hits,
        "sigma_matches": sigma_matches,
        "rule_hits": rule_hits,
    }


# ---------------------------------------------------------------------------
# Phase 8 — Sample events and curated rules (for testing)
# ---------------------------------------------------------------------------

# Sample events used by the regression test suite
SAMPLE_EVENTS: dict[str, dict[str, str]] = {
    "powershell_event": {
        "process_name": "powershell.exe",
        "command_line": "powershell -encodedcommand abc",
        "parent_process": "",
        "process_id": "",
        "event_id": "",
        "user_name": "",
        "computer": "",
        "destination_ip": "",
    },
    "registry_event": {
        "process_name": "notepad.exe",
        "command_line": "",
        "parent_process": "",
        "process_id": "",
        "event_id": "",
        "user_name": "",
        "computer": "",
        "destination_ip": "",
    },
}

# Curated Sigma rules loaded from backend/data/sigma/windows.yml
# These are the 3 rules that should be available via load_rules()
CURATED_RULE_COUNT: int = 3  # Expected count from windows.yml

# ---------------------------------------------------------------------------
# Phase 9 — API endpoint support
# ---------------------------------------------------------------------------

def get_rules_endpoint(rules: Optional[list[dict[str, Any]]] = None) -> dict[str, Any]:
    """Generate the /api/rules endpoint response.

    Returns a dict suitable for JSON serialization, e.g.:
    ``{"pySigma_available": True, "rules": [<rule dicts>]}``

    Parameters
    ----------
    rules : list of dict, optional
        Pre‑loaded rule dicts.  If ``None``, loads via ``load_rules()``.

    Returns
    -------
    dict[str, Any]
        The endpoint response payload.
    """
    if rules is None:
        rules = load_rules()

    rule_summaries: list[dict[str, Any]] = []
    for rule in rules:
        summary: dict[str, Any] = {
            "title": rule.get("title", "<unknown>"),
            "id": rule.get("id", ""),
            "level": rule.get("level", ""),
            "tags": rule.get("tags", []),
        }
        rule_summaries.append(summary)

    return {
        "pySigma_available": pySigma_available,
        "rules": rule_summaries,
    }
