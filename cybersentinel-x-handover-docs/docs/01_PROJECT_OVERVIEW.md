# 01 — Project Overview

## Problem statement

Security-relevant Windows activity is recorded across different event channels and providers. An analyst may need to connect process creation, script execution, registry changes and network events to understand whether a sequence is suspicious. CyberSentinel-X aims to normalize this telemetry, identify behavior of interest, explain detections, connect related events, map observed behavior to ATT&CK and support an investigation workflow.

## Project objectives

1. Collect selected Windows event records through a repeatable export workflow.
2. Normalize records from different providers into a common schema.
3. Detect suspicious behavior with deterministic rules and a trained ML model.
4. Combine rule and ML outputs using a transparent risk-fusion design.
5. Explain why an event or event sequence was flagged.
6. Correlate events using host, account, process, logon and time context.
7. Map supported behavior to relevant MITRE ATT&CK techniques.
8. Present incidents, evidence, timelines and reports in a web interface.
9. Evaluate detection and correlation on documented, labeled data.

## Scope boundaries

### In scope

- Batch export using PowerShell `Get-WinEvent`.
- JSON/CSV ingestion through the frontend/API.
- Windows Security, System, PowerShell operational and optional Sysmon channels where available and permitted.
- Rule detection and a replaceable ML classifier.
- Event-level and incident-level risk/evidence.
- Correlation and timeline reconstruction.
- ATT&CK mapping with evidence-backed associations.
- Academic experiments and reproducible evaluation.

### Not in the initial scope

- A continuously running endpoint agent.
- Remote fleet management or central enterprise deployment.
- Automated containment or remediation.
- A production malware sandbox.
- A claim to detect every malware family.
- Guaranteed attribution of an event to a threat actor.

These can be future extensions only after the research prototype is sound.

## Primary research questions

- RQ1: How effectively can selected Windows event telemetry support detection of predefined suspicious behaviors?
- RQ2: How do rule-only, ML-only and hybrid detection compare on a labeled evaluation set?
- RQ3: Can host, user, process and temporal relationships improve grouping of related event evidence into incidents?
- RQ4: Do evidence-based explanations help an analyst understand why an alert was generated?
- RQ5: How accurately can observed behaviors be mapped to applicable ATT&CK techniques?

These questions are proposals. Finalize them with the project guide before the formal paper.

## Intended users

- Student developer: installs, maintains and extends the application.
- Security analyst/reviewer: inspects alerts, explanations, related events and timelines.
- Faculty evaluator: reviews the problem, architecture, implementation and experimental evidence.

## Success definition

The system is successful when an independent student can install it, import a documented Windows event export, trace the event through normalization and detection, inspect an evidence-backed alert, see related events grouped into an incident, review the ATT&CK mapping and reproduce the evaluation results.
