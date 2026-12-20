# 12 — Frontend Developer Guide

## Role of the frontend

The React application is the analyst presentation and interaction layer. The backend remains authoritative for events, alerts, scores, incidents, timelines and ATT&CK mappings.

## Main routes

- Overview: operational counters, recent alerts and incident summary.
- Event Explorer: search, inspect and upload event files.
- Threat Alerts: triage and inspect explanations.
- Incidents: correlated cases.
- Attack Timeline: chronological event evidence.
- Investigation: combined case workspace and report action.
- MITRE ATT&CK: technique context.
- Detection Lab: synthetic, controlled demonstration flow.

## Data rules

- Fetch domain data through the centralized API service.
- Keep API types aligned with backend response schemas.
- Use loading, error and empty states for every asynchronous view.
- Label synthetic/demo data clearly.
- Do not hardcode metrics, detections, timeline events or mappings.
- Keep filters and drawer state local to the relevant UI.
- Never implement a second detection engine in TypeScript.

## API configuration

Use the agreed Vite variable `VITE_API_BASE_URL` once aligned with the current `frontend/src/services/api.ts`. Avoid machine-specific IP addresses or Linux paths in code. For local development, `127.0.0.1` is suitable when both processes run on the same machine.

## UI conventions

- Retain the SOC analyst visual system.
- Use status color plus text/labels; do not rely on color alone.
- Keep event tables information-dense but readable.
- Use drawers for quick inspection and full Investigation view for case-level analysis.
- Respect keyboard access and reduced-motion preferences.
- Do not add charts unless there is backend data to populate them.

## Change process

1. Confirm the backend endpoint and response contract.
2. Update TypeScript types.
3. Update centralized API service.
4. Implement the page/component.
5. Add loading/error/empty handling.
6. Run TypeScript and production build.
7. Test the workflow against the local backend.
