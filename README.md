# CyberSentinel-X — Phase-II Frontend + Phase-I Backend

CyberSentinel-X is a modular research prototype built from the supplied Phase-I abstract. The Phase-II frontend is an analyst-oriented SOC workspace layered on the unchanged Phase-I FastAPI backend. It provides real backend-driven dashboards, event exploration and ingestion, alerts, incidents, attack timelines, investigation, MITRE ATT&CK context, and a Detection Lab for the synthetic telemetry workflow.

## Why this foundation is flexible

The implementation is deliberately split into ingestion, detection, correlation, explainability, MITRE mapping, investigation, and presentation layers. Later work can replace the baseline ML classifier, add Sysmon/EVTX collection, add richer datasets, improve XAI, add streaming, introduce another database, or add SIEM integrations without redesigning the UI contract.

## Project layout

```text
cybersentinel-x/
├── backend/
│   ├── app/
│   │   ├── detection/        # Rules + baseline ML
│   │   ├── correlation/      # Event-to-incident grouping
│   │   ├── mitre/            # ATT&CK technique mapping
│   │   ├── ingestion/         # Windows JSON normalization
│   │   ├── services/          # Seed/demo data
│   │   └── main.py            # FastAPI + persistence + API
│   ├── data/                 # SQLite DB + imported logs
│   └── requirements.txt
├── frontend/
│   ├── src/components/
│   ├── src/pages/
│   ├── src/services/api.ts
│   └── package.json
├── scripts/
│   ├── export_windows_events.ps1
│   ├── start_windows.ps1
│   └── start_linux.sh
└── docs/
```

## Windows (primary path)

Prerequisites: Python 3.11+ and Node.js 20+ recommended.

Option A — one command:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\start_windows.ps1
```

Option B — two terminals:

Terminal 1:

```powershell
cd backend
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Terminal 2:

```powershell
cd frontend
npm install
npm run dev
```

Open: `http://localhost:5173`

The backend API is available at `http://127.0.0.1:8000/docs`.

### Configure the API base URL

The frontend defaults to `http://127.0.0.1:8000`. To point it at another backend, set `VITE_API_BASE_URL` to the backend origin before starting or building Vite:

```bash
VITE_API_BASE_URL=http://192.168.1.20:8000 npm run dev
```

PowerShell:

```powershell
$env:VITE_API_BASE_URL = 'http://192.168.1.20:8000'
npm run dev
```

The frontend API service appends `/api`; do not include that suffix in the variable.

## Linux

```bash
./scripts/start_linux.sh
```

Open `http://localhost:5173`.

Manual startup is equivalent to the Windows flow:

```bash
cd backend && python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
cd ../frontend && npm install && npm run dev
```

The frontend and backend remain separate applications. The frontend calls the existing `/api/*` contract; detection, risk scoring, correlation, MITRE mapping, incident creation, and timeline reconstruction remain backend responsibilities.

## Import real Windows logs

On Windows, with the backend stopped or while using another PowerShell window:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\export_windows_events.ps1
```

Then open **Event Explorer → Ingest Logs** and select `backend\data\windows_events.json`.

The importer accepts JSON arrays, CSV files, and native `.evtx` files. EVTX parsing uses the lightweight `python-evtx` adapter, normalizes common OSSEM-style field names, and preserves the original XML in `raw_data`.

The exporter skips unavailable channels with a warning. It attempts Security, System, Windows PowerShell, PowerShell Operational, and Sysmon Operational logs; Sysmon is optional. The output is synthetic-safe normalized JSON and retains the original message/record ID in `raw_data`.

For labelled research data, use `PYTHONPATH=backend .venv/bin/python -m app.research.evaluate path/to/labelled-events.json`. Each record must contain `label: benign|malicious`; the command prints a SHA-256 provenance hash and separate rule-only, ML-only, and hybrid metrics. The checked-in demo data is not labelled and must not be used to claim research metrics.

## API workflow

The main API contract is:

```text
GET  /api/health
GET  /api/stats
GET  /api/events
POST /api/events/ingest       multipart field: file (.json or .csv)
GET  /api/alerts
GET  /api/incidents
GET  /api/timeline
GET  /api/mitre
GET  /api/mitre/navigator
GET  /api/rules
GET  /api/demo/malware-chain
```

Ingestion normalizes each record, stores it in SQLite, rebuilds baseline detections, correlates same-host events within ten minutes, and exposes the resulting alerts/incidents. Malformed records are counted as rejected when at least one valid record remains.

### VirtualBox Windows snapshot collection

Set `CSX_ENABLE_VBOX_COLLECTION=true` in the backend environment along with the `CSX_VBOX_*` values shown in `.env.example`. In **Event Explorer**, select **Collect from Windows VM**, provide the configured guest username and password, then select **Start Collection**. The password uses a temporary owner-only VBoxManage password file and is deleted after the job; it is never stored. This collector is a bounded snapshot (up to 150 events per configured channel), not continuous monitoring. A zero-alert result is not a clean-system claim.

### Windows installation and native collection

Native collection reads event logs from the Windows computer running the CyberSentinel-X backend; it does not remotely collect another computer. Install Python 3.11+ and Node.js 20+, then from a normal PowerShell at the repository root run:

```powershell
.\scripts\setup_windows.ps1
.\scripts\start_windows.ps1
```

The setup creates `backend\.venv-windows`, uses the existing locked frontend dependencies, and stores the Windows database at `%LOCALAPPDATA%\CyberSentinelX\cybersentinel.db`. Startup uses native collection mode, disables demo-data seeding, runs the API at `http://127.0.0.1:8010`, and opens Vite at `http://127.0.0.1:5173`.

For Security and other protected event channels, right-click PowerShell and select **Run as administrator**, then run the same scripts. UAC is never bypassed. Without elevation the UI warns that protected channels may be unavailable and reports collector warnings; it does not claim those channels were collected. In Event Explorer select **Collect from This PC**, then review the real snapshot in Events, Alerts, and Incidents. The collector reads at most 150 events per configured channel and never clears Windows event logs.

Linux hosts retain the VirtualBox workflow: use `CSX_WINDOWS_COLLECTION_MODE=auto` (or `virtualbox`) with `CSX_ENABLE_VBOX_COLLECTION=true`. Set `CSX_WINDOWS_COLLECTION_MODE=disabled` to turn off all collection. Fresh databases are not automatically seeded; set `CSX_ENABLE_DEMO_DATA=true` only for an explicit demonstration environment.

## Demo walkthrough

Use **Detection Lab** to view the deterministic synthetic PowerShell chain. It demonstrates encoded PowerShell, transfer activity, registry persistence, network communication, risk scoring, explanations, MITRE IDs, and the correlated incident/timeline. It does not download or execute malware and is not a claim of arbitrary malware classification.

## Development checks

```bash
cd backend && python -m unittest discover -s tests -v
cd ../frontend && npm run build
```

## Current prototype scope

Working now:
- API health endpoint
- SQLite event/alert/incident storage
- Demo telemetry seeding
- JSON/CSV ingestion
- Native EVTX ingestion with raw XML preservation
- Rule-based threat detections
- Curated Sigma-compatible Windows rules and rule provenance
- Pure-Python baseline Naive Bayes risk component
- Combined risk scoring and classification
- Human-readable detection explanation
- MITRE ATT&CK baseline mapping and Navigator layer export
- Alert view
- Correlated incidents
- Attack timeline
- Investigation workspace
- Text investigation report endpoint
- Responsive dashboard

Not claimed as final:
- Production malware sandboxing
- Live EDR-grade telemetry
- Production-trained ML accuracy
- Full Sysmon/EVTX semantic parsing
- Production-scale streaming
- Automated containment

Those are natural Phase-II/final-project extensions.
