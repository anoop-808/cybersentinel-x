# 02 — Installation and Runbook

## Supported operating model

The same Python backend and React frontend should run on Windows and Linux. Windows is required for the PowerShell collection step. Linux is an equally valid development/analysis host and can ingest an exported JSON or CSV file created on Windows.

## Prerequisites

- Python 3.11+; use a tested version and pin dependencies.
- Node.js 20+ and npm.
- Git.
- PowerShell on Windows for the collector.

Do not automatically assume the newest Python version is supported by every pinned dependency. Verify package compatibility before changing the team's standard runtime.

## Linux installation

```bash
cd cybersentinel-x
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r backend/requirements.txt
```

Backend terminal:

```bash
cd backend
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Frontend terminal:

```bash
cd frontend
npm install
npm run dev
```

Visit:

- Frontend: `http://localhost:5173`
- API health: `http://127.0.0.1:8000/api/health`
- API docs: `http://127.0.0.1:8000/docs`

## Windows installation

From PowerShell at the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r backend\requirements.txt
```

Backend terminal:

```powershell
cd backend
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Frontend terminal:

```powershell
cd frontend
npm install
npm run dev
```

If using `scripts/start_windows.ps1` or `.bat`, inspect the current script and verify it opens the backend and frontend in separate processes correctly. Do not run a second Uvicorn instance on a port already in use.

## API base URL

The frontend should use its centralized API service and a Vite environment variable. The agreed name is `VITE_API_BASE_URL`. Example `.env.local` inside `frontend/`:

```text
VITE_API_BASE_URL=http://127.0.0.1:8000/api
```

If the current `api.ts` uses a different variable or default, treat the actual service implementation as authoritative and update this guide after aligning the code.

## Common errors

### `[Errno 98] Address already in use`

Port 8000 is already occupied. Check whether the backend is already running. Do not start another server until you stop the existing process or choose a different port and update the frontend API base URL.

Linux:

```bash
ss -ltnp | grep ':8000'
```

### `cd: frontend: No such file or directory`

You are probably inside `backend/`. Return to the repository root with `cd ..`, then enter `frontend/`.

### SQLite dict binding error

SQLite TEXT columns cannot accept a Python dictionary directly. Serialize raw event payloads as JSON text (for example `json.dumps(payload, default=str)`) or use a SQLAlchemy JSON column consistently.

### Empty/denied Windows log channel

Some channels may not exist or may require elevated permissions and audit-policy configuration. The collector must report a channel-level warning and continue with available channels.

## Local data handling

- SQLite databases are runtime files and should normally be excluded from Git.
- `.venv/`, `node_modules/`, `__pycache__/`, build output and private `.env` files must be ignored.
- Keep test fixtures and synthetic demo data in source control when they contain no sensitive host or user information.
- Never commit actual exported endpoint logs without explicit permission and sanitization.
