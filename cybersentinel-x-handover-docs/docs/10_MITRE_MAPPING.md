# 10 — MITRE ATT&CK Mapping

## Purpose

Map observed behavior to ATT&CK techniques to help analysts communicate and investigate activity. A mapping is an analytic interpretation, not proof that a technique or adversary was present.

## Initial examples for the demo

| ID | Name | Evidence needed |
|---|---|---|
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | PowerShell | Evidence of PowerShell command/script execution; PowerShell process name alone may be insufficient context |
| [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer | Transfer behavior supported by command/file/network evidence |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Registry Run Keys / Startup Folder | A change to a recognized Run/RunOnce or Startup location |
| [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Web Protocols | Evidence of relevant web protocol communication in a command/network context |

## Mapping output

Each mapping should include:

- Technique ID and name.
- Tactic.
- Mapping/catalog version or retrieval date.
- Event IDs supporting the mapping.
- Evidence summary.
- Mapping confidence/strength and rationale.
- Analyst-reviewed status, if applicable.

## Mapping rules

- Keep the ATT&CK mapper independent of UI and detector implementation.
- Avoid unconditional mappings based on one substring.
- Allow multiple techniques only when each has supporting evidence.
- Preserve unmapped events; lack of a mapping is not a parsing error.
- Review technique names/descriptions against the official ATT&CK site during release/paper preparation.
- Record the ATT&CK version or access date used in the experiment.

## References

- Enterprise techniques: https://attack.mitre.org/techniques/
- T1059.001 PowerShell: https://attack.mitre.org/techniques/T1059/001/
- T1105 Ingress Tool Transfer: https://attack.mitre.org/techniques/T1105/
- T1547.001 Registry Run Keys / Startup Folder: https://attack.mitre.org/techniques/T1547/001/
- T1071.001 Web Protocols: https://attack.mitre.org/techniques/T1071/001/
