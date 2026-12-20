from typing import Any


SEVERITY_SCORES = {"informational": 10, "low": 25, "medium": 50, "high": 75, "critical": 95}


def calculate_risk(rule_score: int | float, ml_score: int | float = 0) -> int:
    """Combine the two baseline signals into one bounded score."""
    rule = max(0, min(100, float(rule_score)))
    ml = max(0, min(100, float(ml_score)))
    return max(0, min(100, round(rule * 0.7 + ml * 0.3)))


def aggregate_findings(event: dict[str, Any], findings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Return stable, event-scoped findings and the number of repeated matches removed."""
    event_identity = str(event.get("id") or event.get("fingerprint") or event.get("event_id") or "")
    unique: dict[tuple[str, str, str], dict[str, Any]] = {}
    for finding in findings:
        source = str(finding.get("origin") or finding.get("source") or "legacy").lower()
        rule_id = str(finding.get("rule_id") or finding.get("id") or finding.get("name") or "")
        key = (event_identity, source, rule_id)
        if key in unique:
            continue
        item = dict(finding)
        item.update({
            "event_identity": event_identity,
            "rule_id": rule_id,
            "rule_source": {"sigma": "Sigma", "ml": "ML"}.get(source, "legacy"),
            "matched_fields": dict(item.get("matched_fields") or {}),
            "mitre_techniques": sorted(set(item.get("mitre_techniques") or [])),
        })
        unique[key] = item
    ordered = sorted(unique.values(), key=lambda item: (item["rule_source"], item["rule_id"], item.get("name", "")))
    return ordered, len(findings) - len(ordered)


def score_findings(findings: list[dict[str, Any]], ml_score: int | float | None = None) -> tuple[int, int, str]:
    """Score unique findings using the existing rule/ML blend; ML is optional."""
    contributions = [
        max(0, min(100, int(item.get("score", SEVERITY_SCORES.get(str(item.get("severity", "")).lower(), 0)))))
        for item in findings
    ]
    rule_score = min(sum(contributions), 100)
    risk = calculate_risk(rule_score, 0 if ml_score is None else ml_score)
    labels = [f"{item.get('name', item.get('rule_id', 'rule'))} ({score})" for item, score in zip(findings, contributions)]
    explanation = "Findings: " + ", ".join(labels) if labels else "No detection findings contributed to risk."
    if ml_score is not None:
        explanation += f" Baseline ML contribution: {max(0, min(100, round(float(ml_score))))}."
    return risk, rule_score, explanation


def classify_risk(risk_score: int) -> tuple[str, str]:
    if risk_score >= 90:
        return "CRITICAL", "Malicious"
    if risk_score >= 75:
        return "HIGH", "Malicious"
    if risk_score >= 45:
        return "MEDIUM", "Suspicious"
    return "LOW", "Benign"
