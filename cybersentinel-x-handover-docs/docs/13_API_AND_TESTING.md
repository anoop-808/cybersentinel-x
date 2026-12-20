# 13 — API and Testing Guide

## Core API surface

The current application has or is intended to expose routes similar to:

| Method | Route | Purpose |
|---|---|---|
| GET | `/api/health` | Backend health |
| GET | `/api/stats` | Dashboard counters |
| GET | `/api/events` | Normalized events |
| POST | `/api/events/ingest` | JSON/CSV import |
| GET | `/api/alerts` | Detection results |
| GET | `/api/incidents` | Correlated incidents |
| GET | `/api/incidents/{id}` | Incident details/evidence |
| GET | `/api/timeline` | Timeline records |
| GET | `/api/mitre` | Technique catalog/mappings |
| GET | `/api/demo/malware-chain` | Synthetic Detection Lab scenario |
| GET | `/api/reports/incidents/{id}` | Investigation report (format depends on implementation) |

The live FastAPI OpenAPI document at `/docs` is the authoritative contract. Do not assume every endpoint or response property is identical to this table; update the guide when the code changes.

## Backend tests

At minimum, maintain tests for:

- Health route.
- Valid JSON/CSV ingestion.
- Malformed record handling and partial rejection.
- Normalization and timestamp handling.
- Duplicate detection/idempotency.
- Rule matching and negative/benign cases.
- ML inference contract.
- Risk fusion boundaries.
- Correlation positive and negative cases.
- ATT&CK mapping with evidence.
- Timeline order and incident linkage.
- Database initialization and repeated startup.

Run tests from the repository root (adjust if project config dictates):

```bash
cd backend
python -m pytest -q
```

## Frontend checks

```bash
cd frontend
npm run build
```

Run the configured TypeScript check if it is a separate script, for example `npm run typecheck`.

## Integration checks

Use a fresh temporary test database, not the developer's tracked/runtime database. Exercise:

1. Start backend.
2. Check `/api/health`.
3. Import a known fixture.
4. Confirm accepted/rejected/duplicate counts.
5. Confirm alerts generated.
6. Confirm incident linkage.
7. Confirm timeline order.
8. Confirm ATT&CK evidence.
9. Verify the frontend reflects the imported data.

## Browser workflow

Manually click every route, inspect browser console/network failures and test file upload. A successful TypeScript build does not prove API integration or browser behavior.

## Test-data handling

Use small, synthetic fixture files for unit/integration tests. Keep live endpoint exports out of source control. Tests should reset an isolated DB fixture between runs.
