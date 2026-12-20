# 03 — Development Architecture

## Architectural decisions

| Concern | Decision | Reason |
|---|---|---|
| Windows collection | On-demand PowerShell export to JSON | Simple, auditable, no resident agent for initial scope |
| Import | Frontend upload to FastAPI | One ingestion path for Windows and Linux hosts |
| Backend | FastAPI | Existing implementation and modular Python services |
| Frontend | React + TypeScript + Vite | Existing working SOC interface |
| Storage | SQLite with SQLAlchemy | Portable local research prototype |
| Detection | Rules + trained ML | Compare interpretable deterministic patterns with learned patterns |
| Explainability | Rule evidence first; model feature attribution separately | Avoid calling rule hits sophisticated XAI |
| Correlation | Host/user/process/logon/time/behavior relationships | Evidence-driven grouping |
| ATT&CK | Dedicated mapper/catalog | Keep technique logic out of rules and UI |
| Research | Controlled datasets, labels, held-out evaluation | Reproducibility and defensible claims |

## Component flow

```mermaid
flowchart TD
  A[Windows Event Channels] --> B[PowerShell Exporter]
  B --> C[JSON / CSV]
  C --> D[FastAPI Ingestion API]
  D --> E[Validation and Normalization]
  E --> F[Event Repository / SQLite]
  F --> G[Feature Extraction]
  G --> H[Rule Detector]
  G --> I[ML Detector]
  H --> J[Risk Fusion]
  I --> J
  J --> K[Evidence Explanation]
  K --> L[Correlation Engine]
  L --> M[MITRE Mapper]
  M --> N[Incident and Timeline Services]
  N --> O[FastAPI Read APIs]
  O --> P[React SOC Frontend]
```

## Backend responsibilities

- `main.py` / API routers: HTTP contract, request validation, response serialization. Keep business logic out of route handlers where practical.
- `ingestion/`: input parsing, format validation, normalization and source adapters.
- `models/`: SQLAlchemy persistence/domain models and/or typed schemas. Keep ORM and API DTO concerns clear.
- `db/`: engine, session lifecycle, migrations/initialization and repositories.
- `detection/`: rule evaluation, ML inference and shared detection result types.
- `detection/scoring.py`: one canonical risk fusion/scoring implementation.
- `correlation/`: group candidate related events and alerts into incidents with evidence explaining each link.
- `mitre/`: behavior-to-technique mapping and technique metadata.
- `explainability/` (target module if not yet present): rule evidence and model feature attribution.
- `investigation/` (target module if not yet present): incident assembly, reports and analyst workflow.

## Frontend responsibilities

- `pages/`: route-level views only.
- `components/`: reusable tables, badges, charts, timelines and drawers.
- `services/api.ts`: centralized API client.
- `types/`: TypeScript models matching backend response contracts.

The frontend should render the backend's evidence; it must not duplicate rule logic, calculate independent threat decisions, or fabricate timeline data.

## Data ownership

SQLite/backend owns the canonical events, detections, incident relationships and mapping evidence. React owns transient display state such as filters, open drawers and selected tabs. Imported data is not silently treated as synthetic demo data.

## Processing boundaries

1. Ingestion accepts source payloads and produces normalized events.
2. Detection consumes normalized events and produces detector outputs.
3. Fusion combines rule and ML outputs without hiding their individual scores.
4. Correlation consumes events and detection outputs to generate incident candidates.
5. ATT&CK mapping consumes observed behavior/evidence, not arbitrary UI strings.
6. Investigation aggregates linked evidence for analyst review.

## Extensibility

Add collectors as ingestion adapters, rules as independent definitions, classifiers behind a stable inference interface, and techniques in the mapper/catalog. Avoid a large `main.py` or a monolithic detector. Preserve existing API contracts or version intentional changes.
