# AGENTS.md — CyberSentinel-X repository instructions

## Project intent

CyberSentinel-X is a research-oriented Windows event telemetry detection and incident investigation prototype. Collection is batch PowerShell export -> JSON/CSV -> FastAPI upload. Detection is hybrid (rules + trained ML), with explicit risk fusion, evidence explanations, correlation, MITRE ATT&CK mapping and investigation UI.

## Non-negotiable constraints

- Preserve the existing React + TypeScript + Vite, FastAPI, SQLAlchemy and SQLite stack unless a change is explicitly justified.
- Windows is the collection source; Linux and Windows can host the application.
- Do not create a continuously running agent in the initial scope.
- Do not execute real malware or add destructive/automated response behavior.
- Do not fabricate model accuracy, F1, precision, recall, latency, dataset sizes or benchmark results.
- Clearly label synthetic/demo data.
- Preserve raw source event evidence.
- Keep rule output, ML output and fused risk separately inspectable.
- Do not treat Event Viewer severity as threat risk.
- Do not map ATT&CK techniques without evidence.
- Do not put detection or MITRE logic in React.
- Do not hardcode frontend metrics or event timelines.
- Do not commit `.env`, secrets, live endpoint logs, SQLite runtime databases, `.venv`, `node_modules`, caches or build output.

## Development workflow

1. Inspect repository and current API/model types before editing.
2. Explain the narrow implementation plan.
3. Make small, reviewable changes.
4. Add/update unit tests for ingestion, normalization, detection, scoring, correlation and mapping.
5. Run backend tests and frontend type/build checks.
6. Verify API integration where possible.
7. Review `git diff --check`, `git status` and `git diff --stat`.
8. Do not commit unless the user explicitly asks.

## Architecture boundaries

- Ingestion: parse/validate/normalize source records.
- Persistence: store normalized events and raw source data.
- Detection: rule detector and model inference as separate components.
- Scoring: one centralized, versioned fusion module.
- Explainability: store evidence and model attribution separately.
- Correlation: link events using host/process/user/logon/time evidence; store why they are linked.
- MITRE: separate evidence-backed behavior mapping.
- Investigation: build incidents, timelines and reports.
- API: stable backend contract for the frontend.
- Frontend: presentation, filtering and user interaction only.

## Research methodology requirements

- Use documented, licensed/suitable data.
- Define label unit and ground truth before experiments.
- Keep train/validation/test separation; group by host/session/scenario as appropriate to prevent leakage.
- Compare rule-only, ML-only and hybrid on the same held-out data.
- Report confusion matrix, precision, recall, F1 and class support; add PR analysis for imbalance where appropriate.
- Document thresholds, versions, environment and random seeds.
- State limitations and distinguish synthetic demonstrations from real evaluation.

## Current implementation guidance

The repository has an existing Phase-I/Phase-II implementation. Do not assume paths or contracts from this file alone: inspect the actual code, OpenAPI schema and tests. Common modules include `backend/app/main.py`, `backend/app/ingestion/`, `backend/app/detection/`, `backend/app/correlation/`, `backend/app/mitre/`, `backend/tests/`, and `frontend/src/`.

## Documentation

Keep `README.md` and `docs/` aligned with actual behavior. If a feature is only planned, label it “planned”; if only demonstrated with synthetic data, label it “synthetic demo”.
