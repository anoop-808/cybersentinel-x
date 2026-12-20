# CyberSentinel-X — Architecture Decision Record

Status: Agreed direction for continued development.

## ADR-001 — Windows collection is export/import first

Decision: Use an on-demand PowerShell collector with `Get-WinEvent` to export bounded event records to JSON. The student manually uploads the file through the web UI. Linux can host the application and ingest that export.

Rationale: Keeps endpoint collection separate from the analysis backend; avoids creating a resident agent; makes the evidence file inspectable and repeatable.

Consequences: Not real-time. Collection depends on Windows channel configuration and permissions. A future live collector would require a separate design/security review.

## ADR-002 — Hybrid detection

Decision: Maintain independent rule and ML detectors and evaluate rule-only, ML-only and fused hybrid outputs.

Rationale: Allows explainable deterministic rules and data-driven classification to be compared fairly.

Consequences: Requires labeled data, feature/schema versioning, model artifact management, leakage controls and a documented fusion formula.

## ADR-003 — Research-first scope

Decision: Optimize for reproducible experiments and defensible academic claims rather than enterprise deployment features.

Rationale: The final deliverable is a research-oriented academic prototype.

Consequences: Prioritize dataset quality, ground truth, evaluation, evidence traceability and limitations. Defer autonomous response, always-on endpoint agent, large-scale SIEM and cloud deployment.

## ADR-004 — Keep the existing stack

Decision: Continue React/TypeScript/Vite, FastAPI, SQLAlchemy and SQLite unless a documented limitation justifies a change.

Rationale: Existing working baseline and cross-platform local setup.

Consequences: Avoid unnecessary infrastructure and migrations during the research milestones.
