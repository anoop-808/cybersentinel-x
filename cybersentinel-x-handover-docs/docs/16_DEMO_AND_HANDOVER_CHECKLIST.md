# 16 — Demo and Friend Handover Checklist

## Five-minute demonstration

1. Show the Overview page and explain that counters are returned by the backend.
2. Open Event Explorer and explain the normalized event fields.
3. Open Threat Alerts; select one and explain the observed evidence.
4. Open Detection Lab; explicitly identify its data as synthetic telemetry.
5. Walk through detection, risk, correlation and ATT&CK mapping.
6. Open the correlated incident and its timeline.
7. Open Investigation and show the report output.
8. Explain that real Windows events enter through a PowerShell export and manual upload.

## Before presenting

- Start backend and frontend from a clean terminal.
- Check `/api/health`.
- Open `/docs` and confirm expected routes exist.
- Confirm the database has expected demo data.
- Confirm no browser console errors.
- Test every navigation item.
- Test a small synthetic JSON import in a disposable database.
- Ensure no real endpoint logs or personal data appear in screenshots.
- Keep a backup ZIP and Git commit hash.

## Friend knowledge checklist

The student should be able to explain, without reading code aloud:

- Why Windows logs are exported as JSON.
- Why normalization is needed.
- Difference between event ID and database row ID.
- Difference between event severity and threat risk.
- Difference between a rule match and an ML prediction.
- Why rules-only, ML-only and hybrid must be evaluated separately.
- How related events are correlated.
- Why PIDs can be reused and why process GUIDs help.
- Why a MITRE mapping is an interpretation supported by evidence, not proof.
- How an incident timeline is generated.
- How to reproduce the tests and metrics.

## Git milestone workflow

Before work:

```bash
git status
git log --oneline -5
```

Create a feature branch for substantial work:

```bash
git switch -c feature/windows-event-normalization
```

After a small verified task:

```bash
git diff --check
git status
git diff --stat
```

Run tests/build, review the diff, then commit. Never include runtime databases, `.venv`, `node_modules`, private exports or secrets.

## Handover sign-off

- [ ] Student can clone/extract and run the application.
- [ ] Student can explain frontend/backend boundaries.
- [ ] Student can import a sample event file.
- [ ] Student can trace one event to an alert.
- [ ] Student can explain one rule.
- [ ] Student can explain the ML inference interface.
- [ ] Student can trace an incident correlation.
- [ ] Student can explain one ATT&CK mapping and its evidence.
- [ ] Student can run tests and frontend build.
- [ ] Student knows the next roadmap milestone.
