# CyberSentinel-X — Start Here

**Purpose:** This is the handover guide for the students continuing CyberSentinel-X. Read this file first, then follow the learning path. This guide describes the agreed target architecture and distinguishes existing prototype capability from work still required for a research-grade result.

## What the project is

CyberSentinel-X is a research prototype for explainable threat detection and incident investigation using Windows event telemetry. Its intended workflow is:

1. Export selected Windows Event Logs with a PowerShell collector.
2. Import the JSON/CSV export into the application.
3. Validate and normalize source records into a common event model.
4. Extract behavioral features.
5. Run rule-based detection and a trained ML classifier independently.
6. Fuse their outputs into a documented risk assessment.
7. explain the alert using evidence and model/rule contributions.
8. Correlate related events into incidents.
9. map observed behavior to MITRE ATT&CK techniques.
10. reconstruct a timeline and produce an investigation report.

**Collection decision:** Start with an on-demand PowerShell export followed by manual upload. Do not build a background agent or live streaming collector in the initial research scope.

**ML decision:** Use a hybrid design: rule detector + trained ML detector + a centralized fusion/risk module. Evaluate rules-only, ML-only and hybrid separately.

**Ambition:** Research-oriented prototype. Claims must be supported by reproducible experiments, documented labels and real measurements.

## Implementation status at handover

This status reflects the student/Codex reports and the successful browser demonstration shared in the conversation. It is not a fresh audit of the latest local Git checkout. Re-run tests before relying on it.

| Capability | Handover status | What remains |
|---|---|---|
| React/TypeScript SOC UI | Running and manually demonstrated | Continue browser regression checks |
| FastAPI + SQLite | Running with demo data | Verify clean-clone DB initialization and remove runtime DB from Git if tracked |
| JSON/CSV ingestion | Implemented and contract checks reported | Exercise a real sanitized Windows export end-to-end |
| PowerShell event exporter | Script implemented | Execute on Windows and validate provider-specific XML parsing |
| Rule detection | Baseline implemented | Improve precision/negative cases and version rules |
| ML component | Lightweight baseline exists | Train and evaluate on a suitable labeled dataset; do not treat lexical baseline as research result |
| Risk scoring | Centralized scoring reported | Calibrate and document fusion |
| Correlation | Basic engine exists | Add stronger identity links and incident-level evaluation |
| MITRE mapping | Baseline mapping exists | Evidence-backed validation and mapping-version tracking |
| Investigation/reporting | Basic investigation UI and text report exist | Strengthen evidence integrity and report format |
| Research evaluation | Not yet established | Dataset selection, labels, split protocol and experiments |

## Repository map (verify against current checkout)

- `backend/app/main.py`: FastAPI app and current route assembly.
- `backend/app/ingestion/`: input validation and normalization added during Phase-I completion.
- `backend/app/detection/engine.py`: detection orchestration/rules.
- `backend/app/detection/ml_model.py`: current ML baseline.
- `backend/app/detection/scoring.py`: centralized risk scoring added during Phase-I completion.
- `backend/app/correlation/engine.py`: event grouping/correlation.
- `backend/app/mitre/mapper.py`: technique mapping.
- `backend/tests/`: backend test suite (reported four passing tests at handover).
- `frontend/src/pages/`: SOC pages including Detection Lab.
- `frontend/src/services/api.ts`: centralized frontend API client.
- `scripts/export_windows_events.ps1`: Windows event export.

Exact class/function names and response fields must be read from code and `/docs`; this map is a navigation aid, not a substitute for source inspection.

## What currently exists

Based on the project handover and the reported Codex validation, the repository has a React/TypeScript/Vite frontend, FastAPI backend, SQLite persistence, JSON/CSV ingestion, a PowerShell Windows-log exporter, rule and baseline ML detection, risk scoring, correlation, MITRE mapping, Detection Lab, incident/timeline/investigation views, and backend tests. The reported validation included four passing backend tests, TypeScript checking and a production frontend build.

Treat that as the **last reported checkpoint**, not a guarantee that every feature has been tested on every machine. Re-run the checks below after pulling or extracting the latest project.

## First-day setup

### Requirements

- Python 3.11+ (prefer the same supported minor version across team machines; check dependency wheels before adopting a newer Python release).
- Node.js 20+ and npm.
- Git.
- Windows 10/11 for running the PowerShell collector and collecting Windows logs.
- Linux or Windows can host the FastAPI backend and React frontend.

### Run on Linux

From the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r backend/requirements.txt
```

Terminal 1:

```bash
cd backend
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Terminal 2:

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. API documentation is normally at `http://127.0.0.1:8000/docs` and health at `http://127.0.0.1:8000/api/health`.

### Run on Windows

Open PowerShell in the repository root. Use the included Windows launcher if its current implementation has been tested on that machine:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\start_windows.ps1
```

If using separate terminals, create/activate a virtual environment, install `backend\requirements.txt`, run Uvicorn from `backend`, then run `npm install` and `npm run dev` from `frontend`. Follow the current README if commands differ.

## The first workflow to demonstrate

1. Start backend and frontend.
2. Open Overview and confirm the dashboard numbers load from the API.
3. Open Event Explorer and inspect an event.
4. Open Threat Alerts and inspect a detection reason.
5. Open Detection Lab and identify the data as synthetic/demo telemetry.
6. Open Incidents, Attack Timeline, MITRE ATT&CK and Investigation.
7. Export a Windows event sample on a Windows machine, upload the resulting file through Event Explorer and confirm ingestion results.

Do not describe synthetic telemetry as live endpoint data.

## How to learn the code

Read in this order:

1. `01_PROJECT_OVERVIEW.md`
2. `02_INSTALLATION_AND_RUNBOOK.md`
3. `03_ARCHITECTURE.md`
4. `04_DATA_MODEL_AND_NORMALIZATION.md`
5. `05_WINDOWS_COLLECTION.md`
6. `06_DETECTION_AND_RULES.md`
7. `07_MACHINE_LEARNING.md`
8. `08_RISK_AND_EXPLAINABILITY.md`
9. `09_EVENT_CORRELATION.md`
10. `10_MITRE_MAPPING.md`
11. `11_INCIDENT_INVESTIGATION.md`
12. `12_FRONTEND_GUIDE.md`
13. `13_API_AND_TESTING.md`
14. `14_RESEARCH_METHODOLOGY.md`
15. `15_ROADMAP.md`
16. `16_DEMO_AND_HANDOVER_CHECKLIST.md`

## Rules for continuing developers

- Never make a UI-only mock look like a backend result.
- Preserve existing API contracts unless a deliberate migration is documented and tested.
- Do not train/evaluate on the same records used to report final performance.
- Keep raw source evidence; do not discard it during normalization.
- Treat process IDs as time-scoped and host-scoped. Prefer Process GUIDs when Sysmon provides them.
- Do not map an ATT&CK technique only because a word appeared in a command line; require supporting behavior/evidence.
- Do not call rule explanations “Explainable AI” without model-specific explanation. Label rule evidence and ML feature attribution accurately.
- Never execute real malware for a demonstration. Use synthetic data or safe, controlled test scenarios in an isolated lab.
- Make a Git commit before and after each meaningful milestone.

## What to do first

Do not immediately add more UI features. First make a clean reproducible run, verify current tests, verify JSON ingestion, and test the collector on a Windows host. Then begin the research milestones in `15_ROADMAP.md`.
