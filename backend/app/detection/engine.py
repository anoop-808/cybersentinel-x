from typing import Any

from .ml_model import BaselineNBClassifier
from .inference import ModelInference
from .scoring import aggregate_findings, classify_risk, score_findings
from .sigma_adapter import load_rules, match_rules

RULES = [
    {
        "name": "Suspicious PowerShell",
        "terms": ["powershell", "encodedcommand"],
        "score": 58,
        "mitre": "T1059.001",
        "reason": "PowerShell execution contains suspicious encoded-command indicators.",
    },
    {
        "name": "PowerShell Download",
        "terms": ["powershell", "invoke-webrequest"],
        "score": 50,
        "mitre": "T1105",
        "reason": "PowerShell references a file/network transfer command.",
    },
    {
        "name": "Registry Run Key Persistence",
        "terms": ["run\\", "currentversion\\run"],
        "score": 55,
        "mitre": "T1547.001",
        "reason": "Registry activity targets a common startup persistence location.",
    },
    {
        "name": "Suspicious Remote Connection",
        "terms": ["203.0.113."],
        "score": 28,
        "mitre": "T1071.001",
        "reason": "Network activity references a documentation-range external address used in the demo scenario.",
    },
    {
        "name": "Unusual Process Parent",
        "terms": ["winword.exe->powershell.exe", "excel.exe->powershell.exe"],
        "score": 35,
        "mitre": "T1204.002",
        "reason": "Office application spawning PowerShell is treated as suspicious in this baseline.",
    },
]


def _sigma_techniques(match: dict) -> list[str]:
    return [tag.split(".", 1)[1].upper() for tag in match.get("tags", []) if tag.lower().startswith("attack.t")]


class DetectionEngine:
    def __init__(self, model: Any = None, ml_inference: ModelInference | None = None) -> None:
        self.model = model if model is not None else BaselineNBClassifier()
        self.ml_inference = ml_inference
        self.sigma_rules = load_rules()

    def analyze(self, event: dict) -> dict:
        sigma_matches = match_rules(event, self.sigma_rules)
        is_script_block = (
            event.get("source") == "Microsoft-Windows-PowerShell"
            and event.get("channel") == "Microsoft-Windows-PowerShell/Operational"
            and str(event.get("event_id")) == "4104"
        )
        text = " ".join(
            str(event.get(k, ""))
            for k in ["event_type", "process_name", "command_line", "parent_process", "registry_path", "destination_ip"]
        ).lower()
        if not is_script_block:
            text = f"{text} {event.get('raw_data', '')}".lower()
        rule_hits = []
        reasons = []
        mitre = []
        findings = []
        for rule in RULES:
            if all(term in text for term in rule["terms"]):
                rule_hits.append(rule["name"])
                reasons.append(rule["reason"])
                mitre.append(rule["mitre"])
                findings.append({"origin": "legacy", "rule_id": f"legacy:{rule['name'].lower().replace(' ', '-')}", "name": rule["name"], "severity": "legacy", "score": rule["score"], "matched_fields": {}, "mitre_techniques": [rule["mitre"]], "evidence": rule["reason"], "provenance": {"rule": rule["name"]}})
        for match in sigma_matches:
            rule_hits.append(f"Sigma: {match['name']}")
            reasons.append(match["evidence"])
            mitre.extend(_sigma_techniques(match))
            findings.append({"origin": "sigma", **match, "mitre_techniques": _sigma_techniques(match)})
        ml_result = None
        if self.ml_inference is not None:
            try:
                ml_result = self.ml_inference.predict(event).to_dict()
            except Exception as exc:
                ml_result = {"prediction": "unknown", "risk_score": None, "model_available": False, "inference_status": "error", "metadata": {"reason": str(exc)}}
            ml_score = ml_result["risk_score"] if ml_result["model_available"] else None
            if ml_result["model_available"] and ml_result["prediction"] == "malicious":
                findings.append({"origin": "ml", "rule_id": f"ml:{ml_result['metadata'].get('model_id', 'unknown')}", "name": "ML malicious prediction", "severity": "informational", "score": 0, "matched_fields": {}, "evidence": "Persisted model prediction; see ML provenance.", "provenance": ml_result["metadata"], "mitre_techniques": []})
        else:
            # M5 compatibility: this legacy in-memory baseline remains separate from persisted M6 inference.
            ml_score = self.model.predict_risk(text) if self.model is not None else None
        findings, suppressed_duplicates = aggregate_findings(event, findings)
        risk, rule_score, risk_explanation = score_findings(findings, ml_score)
        severity, classification = classify_risk(risk)
        if not reasons and ml_score is not None and ml_score >= 45:
            reasons.append("Baseline ML classifier identified a high-risk lexical pattern.")
        if not reasons:
            reasons.append("No strong rule match was observed; baseline model risk remains low.")
        return {
            "title": f"{classification} activity detected",
            "severity": severity,
            "risk_score": risk,
            "classification": classification,
            "rule_hits": rule_hits,
            "findings": findings,
            "suppressed_duplicates": suppressed_duplicates,
            "risk_explanation": risk_explanation,
            "explanation": " ".join(reasons),
            "mitre_techniques": sorted(set(mitre)),
            "ml_score": ml_score,
            "ml_result": ml_result,
            "rule_score": rule_score,
        }
