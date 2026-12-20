# CyberSentinel-X master roadmap

## Status

Current milestone: M9 — End-to-end validation and release readiness. Validation is complete with documented release limitations.

| Milestone | Status | Acceptance criteria |
| --- | --- | --- |
| M0 — Repository baseline and architecture audit | Complete | Git state, architecture, telemetry shape, and test baseline recorded. |
| M1 — Windows endpoint and telemetry acquisition | Complete | Windows PowerShell 5.1 collector passed 21 endpoint tests; 548 genuine events transferred. |
| M2 — Windows event normalization | Complete | Exact provider/channel/ID mappings for Security 4624/4625 and PowerShell Operational 4104; raw evidence preserved; regression coverage passes. |
| M3 — Ingestion, database reliability and duplicate prevention | Complete | Additive schema migration, idempotent persistence, raw-evidence retention, and temporary-database regression coverage. |
| M4 — Sigma integration and detection engine | Complete | Validated package-relative Sigma loading, provenance-aware engine findings, safe Windows semantics, and a persistence/detection failure boundary. |
| M5 — Risk scoring and event correlation | Complete | Unified findings, deterministic risk/correlation, and isolated dataset validation are complete. |
| M6 — ML training, evaluation and inference integration | Complete (infrastructure) | Reproducible schema/provenance contracts and optional inference are complete; no production-ready model is validated. |
| M7 — MITRE ATT&CK mapping and incident investigation | Complete | Evidence-scoped incident techniques and deterministic investigation timelines are available. |
| M8 — SOC frontend integration | Complete | Existing React workstation is verified against real API contracts and additive M4–M7 types. |
| M9 — End-to-end validation, documentation and final release | Complete with limitations | Temporary-database end-to-end validation and regression checks pass; packaging/release require reviewed file selection. |

## M0 baseline audit

- Branch: `feature/selective-open-source-integration`.
- Pre-existing modified files include backend detection, ingestion, correlation, MITRE, API, tests, collector, frontend, requirements, and README changes. Pre-existing untracked files include the Windows dataset, Sigma/ML modules and tests, research material, collector fixtures, and handover documentation. M2 does not overwrite or stage them.
- Architecture: FastAPI normalizes uploaded JSON/CSV/EVTX before SQLite `Event` persistence; detection combines baseline rules and a lexical NB model; correlation groups alerts; MITRE maps event text; React consumes the API. The database schema has canonical event columns plus `raw_data` only.
- Frontend was inspected and intentionally not modified for M2.
- Dataset inspected read-only: 548 events; prominent types are 119 PowerShell Operational 4104, 26 Security 4624, and 41 Security 4625. Its envelope has `provider`, `channel`, `event_id`, and `raw_data.event_data`. No Sysmon events are inferred from unrelated Event ID 1 records.
- Initial Python test baseline: 52 passed, 14 failed when run as `PYTHONPATH=. pytest -q` from `backend`. The 14 pre-existing failures are Sigma tests caused by unavailable `sigma`/pySigma and no loaded default Sigma rules. Two FastAPI `on_event` deprecation warnings were also present. Running `pytest` without `PYTHONPATH=.` instead fails collection because `app` is not importable; this is an existing test invocation limitation.

## M2 decisions and completed work

- `source` is the Windows provider. `channel` remains original evidence in `raw_data` because the current `Event` database model has no channel column.
- `user_name` means the principal the event concerns. For 4624 and 4625 it is `TargetUserName`, never `SubjectUserName`; the latter is the actor and remains in event evidence.
- Security mappings run only for provider `Microsoft-Windows-Security-Auditing`, channel `Security`, and the matching event ID. 4624 maps target user, target logon ID, process name, and process ID. 4625 maps target user, subject logon ID, process name, and process ID.
- `IpAddress` is authentication source evidence and is never mapped to `destination_ip`. Target/domain/SID, logon type, IP/port, status/substatus/failure reason, authentication package, and actor fields remain intact in `raw_data.event_data`.
- PowerShell 4104 mappings run only for `Microsoft-Windows-PowerShell` / `Microsoft-Windows-PowerShell/Operational` / `4104`. `ScriptBlockText`, ID, sequence metadata, and path remain evidence; script text is not copied into `command_line` and is not itself treated as malicious by normalization.
- Original raw evidence is JSON-preserved. Generic JSON normalization remains supported.
- When an importer supplies `EventData` beside `raw_data`, M2 copies that object into raw evidence without replacing the original raw fields.

## Pending work and known limitations

- M3 adds `channel`, `record_id`, and `fingerprint` as event metadata. Individual Windows event-specific fields remain in `raw_data`; no wide, event-type-specific table was added.
- No production/local database migration or import of the 548-event dataset was performed during M3.
- The current detection implementation searches `raw_data`; M2 does not change detection behavior, so downstream M4 must establish telemetry-aware detection semantics for benign PowerShell activity.

## M3 database and ingestion decisions

- Audit found a SQLAlchemy `Event` model with canonical fields and `raw_data`, SQLite initialization through `Base.metadata.create_all`, no migration framework, and a single `save_events` commit loop. Existing JSON/CSV/EVTX parsers normalize before persistence; the endpoint rebuilds legacy alerts and incidents after storage.
- The proposed and implemented migration is additive: add nullable `channel`, `record_id`, and `fingerprint` columns only when absent, then create a unique SQLite index on non-null fingerprints. It does not drop, recreate, backfill, or deduplicate historical rows. Existing rows retain a null fingerprint and remain accessible.
- Migration runs at application startup, is repeatable, and was tested only against temporary old-schema databases. The existing project SQLite database was inspected but not migrated.
- New identity is SHA-256 over `(computer, channel, provider, record_id)` when a record ID exists. Without it, identity includes computer, channel, provider, event ID, normalized timestamp, and a SHA-256 hash of canonicalized original payload. This prevents collisions across host, channel, and provider while preserving distinct legitimate records.
- Records are normalized and fingerprinted before the write transaction. Inserts use the unique fingerprint index; a repeated event is reported as `duplicates`, while an unexpected write failure rolls back the whole batch. The existing API fields remain; `duplicates` is additive.
- Temporary-database dry run of the 548-event file stored 548 records on first import and stored 0 / reported 548 duplicates on second import. No source event content was printed.
- M3 tests: 8 ingestion/persistence tests and 6 M2 normalizer tests pass. Full suite result is 61 passed, 14 failed; the same 14 deferred pySigma/Sigma-loading failures remain, with no M3 failures added.
- The endpoint still rebuilds alerts/incidents after the event transaction. That legacy coupling is unchanged and should be separated or made explicitly failure-aware in M4; M3 does not introduce detection changes.

## M4 Sigma and detection decisions

- The prior 14 failures had two environmental causes: tests used the system Python rather than the repository `.venv`, where the declared `pySigma==2.0.0` was installed; and default rule discovery used a working-directory-relative path. `requirements.txt` already declares pySigma; the reproducible complete-suite command is `PYTHONPATH=backend .venv/bin/python -m pytest -q backend/tests backend/app/detection/tests` from the repository root.
- Rule discovery is now package-relative. Three curated rules load and validate with pySigma and no warnings: `11111111-1111-4111-8111-111111111111` (PowerShell encoded command, high, `T1059.001`), `22222222-2222-4222-8222-222222222222` (PowerShell download, medium, `T1105`), and `33333333-3333-4333-8333-333333333333` (Run key, high, `T1547.001`).
- `DetectionEngine` loads its Sigma rules once, evaluates an event once, and returns structured Sigma findings alongside legacy findings. Sigma findings preserve identifier, source, level, tags, matched normalized fields, description-based evidence, and provenance. Legacy rules remain enabled.
- If a Sigma finding supplies the same ATT&CK technique as a legacy rule, the duplicate legacy finding is suppressed. The two origins remain distinguishable in `findings`.
- Actual Security 4624/4625 telemetry and PowerShell Operational 4104 script blocks do not automatically create findings. For a genuine 4104, `raw_data` / `ScriptBlockText` is excluded from legacy command-line matching; existing Sigma rules only match their declared fields.
- Event persistence commits before alert rebuilding. A later detection failure returns `ingested_with_detection_error` and an additive `detection_error` while retaining the persisted events; existing response keys are unchanged.
- M4 validation: 79 passed, 0 failed with the declared project virtual environment. The former 14 Sigma failures are resolved. FastAPI deprecation warnings remain. Production SQLite was not migrated or imported.

## M5 risk scoring, aggregation, and correlation decisions

- Baseline architecture verified: `DetectionEngine` produces legacy and Sigma findings; `calculate_risk` retains the established bounded 70% rule / 30% baseline-ML blend and the existing 45/75/90 alert classification thresholds. Alerts and incidents are derived from persisted events by `rebuild_alerts_and_incidents`; event fingerprints remain the M3 persistence identity.
- Changed files: `backend/app/detection/scoring.py`, `backend/app/detection/engine.py`, `backend/app/correlation/engine.py`, `backend/app/main.py`, `backend/app/db/migrations.py`, `backend/tests/test_detection_engine.py`, `backend/tests/test_m5_risk_correlation.py`, and this roadmap. No frontend, collector, normalizer, Sigma rule, or production database change was made.
- Finding aggregation is event-scoped and deterministic. Findings retain event identity, rule identifier/source, severity or established rule score, matched fields, evidence, explanation/provenance, and ATT&CK techniques. The uniqueness key is event identity plus origin plus rule ID, so a repeated evaluation of one rule is suppressed while distinct legacy and Sigma rules for the same event are retained. Incident identity is intentionally separate and references alert/event identities rather than changing finding identity.
- Event risk is the capped sum of unique existing finding contributions, then the pre-existing blend is applied. Legacy rules keep their existing scores; Sigma retains the pre-existing level mapping (informational 10, low 25, medium 50, high 75, critical 95). An unavailable ML score is treated as absent/zero, not fabricated. The risk explanation lists contributing findings and, when present, the baseline ML contribution. A benign no-finding event scores zero when no ML result is available.
- Alerts persist a snapshot of unified findings and the risk explanation through additive `alerts.findings` and `alerts.risk_explanation` migration columns. The alert API only gains additive fields. Rebuild first analyzes all events, then replaces derived alerts/incidents in one transaction; an analysis failure retains the previous derived records and cannot roll back already committed event ingestion.
- Correlation only starts from an alert with supporting findings. It never joins different hosts, uses an inclusive deterministic 600-second window, and only attaches an unalerted event when host plus process ID, logon ID, or target account match. Alerted events retain compatible same-host/time grouping. Incident risk remains the highest related event risk (not an event score); its explanation states that decision and includes event-risk explanations. Original event references, alerts/findings, host, users, time range, ATT&CK techniques, and evidence references remain available through the incident API.
- Safe event semantics remain unchanged: a successful 4624 or lone 4625 produces no finding; no source IP is invented; 4104 script-block evidence remains out of command-line matching. The controlled test coverage includes those behaviors.
- Isolated 548-event dry run: 548 total evaluated and stored in a temporary SQLite database; 0 events with legacy findings; 0 with Sigma findings; 0 combined findings; 0 suppressed duplicate findings; 0 alerts; 0 incidents. The temporary database was deleted. The production SQLite database was neither migrated nor imported.
- Validation command: `PYTHONPATH=backend .venv/bin/python -m pytest -q backend/tests backend/app/detection/tests` from repository root: **86 passed, 0 failed** (17 existing FastAPI deprecation warnings). This is +7 tests from the M4 verified baseline of 79 passed, 0 failed. M5 is complete.

### M5 remaining limitations

- Finding and incident snapshots are rebuilt-derived records; analyst status/history preservation and a richer incident-finding join model are deferred.
- Same-host alerted events inside the time window preserve prior grouping compatibility; stronger sequence/entity requirements can be introduced only with a documented correlation policy and representative telemetry.
- ML calibration/fusion remains deferred to M6; M5 uses the existing baseline score only when it is available.

## M6 ML pipeline and safe inference decisions

- Changed files: `backend/app/detection/dataset_loader.py`, `backend/app/detection/feature_extractor.py`, `backend/app/detection/training.py`, `backend/app/detection/persistence.py`, `backend/app/detection/inference.py`, `backend/app/detection/engine.py`, `backend/app/detection/scoring.py`, `backend/app/detection/tests/test_feature_extractor.py`, `backend/tests/test_m6_ml.py`, and this roadmap. No collector, normalizer, persistence/ingestion behavior, Sigma rules, correlation, frontend, production database, or Windows telemetry file was modified.
- Dataset audit: the only supplied Windows dataset is `backend/data/windows_events.json` with 548 records. It has 0 confirmed benign labels, 0 confirmed malicious labels, and 548 missing/unknown labels; all scenario identifiers are missing; duplicate count is 0; 0 records lack every usable feature. Providers are retained as source provenance, but no label provenance exists. It is an inference fixture only, never training data.
- The checked-in `backend/model.json.model` is not a validated model artifact: it represents only two synthetic class counts and lacks `dataset_fingerprint` and `model_id` provenance. It is deliberately rejected by the M6 loader. No training run, accuracy, precision, recall, F1, confusion matrix, or generalization claim is reported because no verified labelled dataset is available.
- Feature schema `v2.0.0` is deterministic and uses only available normalized source/channel, event type/ID, process/parent, command line, and network destination fields. Labels, accounts, host identifiers, timestamps, source metadata, and raw/script-block evidence are excluded. Missing values remain absent rather than synthesized; PowerShell script blocks and authentication source IP are not repurposed.
- The existing lightweight Naive Bayes training pipeline remains the experimental candidate and now consumes the same stable feature text. Scenario-aware splitting, dataset fingerprints, fixed seeds, class distributions, and feature schema metadata remain part of its result contract. A meaningful scenario-aware evaluation remains blocked by data quality, not replaced with fabricated samples.
- JSON model artifacts are atomically persisted and now require a compatible feature schema, model identifier, and SHA-256 dataset fingerprint before loading. Unavailable/invalid models return `prediction: unknown`, `risk_score: null`, and `inference_status: unavailable`; they are not represented as benign or zero-risk predictions.
- `DetectionEngine` accepts an optional `ModelInference`. A successfully loaded model produces separately identifiable ML provenance and may use the established M5 ML blend; unavailable/error states are returned separately and cannot break ingestion or remove legacy/Sigma findings. The existing M5 in-memory baseline path remains unchanged when optional persisted inference is not supplied. This is compatibility preservation, not a claim that the embedded baseline is validated.
- Risk fusion is intentionally unchanged: the only available fusion is the existing bounded M5 70% unique-rule / 30% ML-score calculation. No new ML threshold or weight was invented; a validated, calibrated labelled evaluation is required before enabling persisted-model fusion operationally.
- 548-event inference experiment: 548 processed, 0 rejected, 0 missing all usable features, model unavailable, 0 valid predictions, and no model-inference errors beyond the expected artifact-provenance rejection. The production database was not opened, migrated, or imported.
- Validation command: `PYTHONPATH=backend .venv/bin/python -m pytest -q backend/tests backend/app/detection/tests` from repository root: **91 passed, 0 failed** (17 existing FastAPI deprecation warnings), compared with M5's 86 passed, 0 failed. M6 infrastructure is complete; production-ready ML validation is blocked by the absence of independently verified labels and scenarios.

### M6 remaining blockers

- Obtain a labelled dataset with documented source and label provenance, enough independent benign/malicious scenarios, and a held-out scenario group before measuring or deploying a candidate model.
- Calibrate an operational ML decision threshold and assess overlap with rule/Sigma detections before turning optional ML fusion on for production alerts.

## M7 ATT&CK and incident investigation decisions

- Baseline: branch remains `feature/selective-open-source-integration`; the pre-existing dirty worktree was preserved. The M6 full-suite baseline was 91 passed, 0 failed.
- Changed files: `backend/app/mitre/mapper.py`, `backend/app/mitre/stix_loader.py`, `backend/app/main.py`, `backend/tests/test_m7_investigation.py`, and this roadmap. No database schema change, collector/normalizer, detection rule, correlation, frontend, production migration, or telemetry import was performed.
- ATT&CK source is the existing five-technique `local-baseline` catalog, attributed to the ATT&CK STIX repository but without a bundled STIX snapshot/version. It is therefore incomplete and potentially stale; no coverage/currentness claim is made. The STIX loader now retains kill-chain tactic names when a selected local bundle is supplied.
- Technique mapping is evidence-led: incident mappings are built only from persisted alert findings, validate IDs against the local catalog, retain Sigma/legacy source, rule ID, provenance, evidence, and event reference, and reject unknown IDs. Sub-techniques are explicitly marked. Existing generic `map_event_to_mitre` behavior remains untouched for compatibility but is not used to create incident mappings.
- Investigation responses now include affected hosts/accounts, separately represented Security authentication source IPs and destination IPs, timezone-aware start/end, alerts/findings, deduplicated techniques, finding-to-technique mappings, evidence references, and a deterministic `(timestamp, database id)` timeline. Target account remains `user_name`; actor evidence remains only in original raw evidence.
- API: `/api/incidents/{id}` is extended additively with `timeline`, `technique_mappings`, plural hosts, source/destination IP context, and time range. `/api/mitre/navigator` remains compatible and filters unknown IDs. Existing frontend contracts remain valid; M8 may consume the additive fields without a redesign.
- Validation: `PYTHONPATH=backend .venv/bin/python -m pytest -q backend/tests backend/app/detection/tests` returned **94 passed, 0 failed** with 17 existing FastAPI deprecation warnings (+3 tests versus M6). Navigator export remains ATT&CK Navigator-compatible for observed, catalogued techniques.

### M7 remaining limitations and M8 contract

- A full versioned local ATT&CK STIX bundle is absent, so only the curated local subset can be validated. Mapping strength is intentionally not invented.
- M8 can use `timeline`, `technique_mappings`, `source_ips`, `destination_ips`, `affected_computers`, `start_timestamp`, and `end_timestamp` from the incident endpoint; it should present missing fields as unavailable evidence, not inferred context.

## M8 frontend integration decisions

- Frontend audit found all production pages already use `frontend/src/services/api.ts`, which honors `VITE_API_BASE_URL`, handles failed HTTP responses, and routes Dashboard, Events, Alerts, Incidents, Investigation, Timeline, MITRE, Detection Lab, and ingestion to real FastAPI endpoints. No production view injects fabricated event, alert, incident, or metric rows.
- Changed files: `frontend/src/types/index.ts` and this roadmap. Types now include actual M3 channel metadata, M4/M5 findings and risk explanations, plus M7 investigation timeline, network, account, and time-range fields. No backend contracts, frontend dependencies, collector, ingestion, or detection logic changed.
- Dashboard uses `/stats`, `/alerts`, and `/incidents`; Event Explorer uses normalized `/events` and the existing ingestion endpoint; Alerts use backend findings/rule hits/ATT&CK IDs; Incidents/Investigation use backend-linked events and evidence; MITRE uses the validated local technique catalog and Navigator export remains available. Empty/error handling is present in existing views; zero statistics are not replaced with fabricated values.
- Detection Lab and ingestion remain API-backed. ML display remains limited to backend-derived fields; the frontend does not turn unavailable ML into benign.
- ATT&CK presentation remains limited to the local five-technique catalog and must not be read as comprehensive coverage. M7 additive investigation fields are available in the central client type contract for M8/M9 consumption.
- Validation: `npm run build` in `frontend` completed successfully. Backend regression command `PYTHONPATH=backend .venv/bin/python -m pytest -q backend/tests backend/app/detection/tests` completed with **94 passed, 0 failed** and 17 existing FastAPI deprecation warnings. No browser session was run; production build and contract inspection only. M8 is complete.

## M9 final validation and release readiness

- Repository baseline: branch `feature/selective-open-source-integration` remains a deliberately dirty, uncommitted worktree; all pre-existing changes were preserved. Startup defaults to `backend/data/cybersentinel.db`, invokes additive migration at startup, and must not be pointed at a production database without a backup and copy-validation step.
- Exact files changed: this roadmap only. Validation used temporary files/databases and left no production database migration, telemetry import, release tag, commit, push, or deployment.
- End-to-end backend result (temporary SQLite): the controlled 548-event Windows JSON copy normalized and persisted 548 events, retained metadata/evidence through the normal pipeline, and generated 0 alerts/incidents. That result is consistent with current safe semantics: Security 4624/4625 and PowerShell 4104 do not automatically become findings, and the dataset lacks matching process-command evidence for the curated rules.
- Controlled detection result (sanitized laboratory fixtures, not real telemetry): two harmless normalized PowerShell process-creation records—encoded command and Invoke-WebRequest to `example.invalid`—stored as 2 events, generated 2 alerts and 1 correlated incident, with 2 incident timeline events and validated ATT&CK `T1059.001` and `T1105`. A repeated import stored 0 and reported 2 duplicates. This verifies legacy/Sigma findings, risk explanations, correlation, investigation links, and ATT&CK evidence without executing malware or changing real telemetry.
- Database/migration: the isolated database was created, passed the repeatable additive migration, and was deleted after validation. Existing migration regression tests cover old-schema retention. No backup/copy of the user's configured production database was made because it was never opened or migrated.
- Frontend: `npm run build` passed. Browser-session validation was **not performed**: no existing browser automation harness was available and no dependency was installed. Manual verification: start backend against a disposable database, run `npm run dev` from `frontend`, then verify Dashboard, Event Explorer ingestion/detail, Alerts, Incidents/Investigation timeline, MITRE, Detection Lab, an empty database, and backend-unavailable error handling.
- Windows endpoint: collector workflow and docs were reviewed. It targets Windows PowerShell 5.1, bounded Security/System/PowerShell channels, preserves EventData/record ID, and skips optional Sysmon gracefully. Existing Windows VM collection had no Sysmon; this remains a documented limitation. No Windows recollection was run.
- ATT&CK: local `local-baseline` five-technique catalog and Navigator-compatible export remain valid only for catalogued IDs. No STIX refresh was performed; coverage is not comprehensive and may be stale.
- ML release gate: unavailable/invalid persisted models remain explicit unknown/unavailable states and do not become benign predictions; no validated model, labels, metrics, or ML production claim exists. Legacy/Sigma detection remains release-path functionality.
- Security/configuration review: `.gitignore` excludes `.venv`, `node_modules`, frontend build output, and `backend/data/*.db`; no `.env` was found in the tracked project root (only `.env.example`). The supplied 548-event file includes sensitive raw Windows authentication detail and must be excluded from any public package. `VITE_API_BASE_URL` is configurable. Raw evidence should remain access-controlled.
- Regression: `PYTHONPATH=backend .venv/bin/python -m pytest -q backend/tests backend/app/detection/tests` = **94 passed, 0 failed**, matching M8; 17 FastAPI deprecation warnings remain. `frontend npm run build` = passed. No frontend unit/integration or browser tests exist, so those are not claimed.

### M9 release status

- **Fully verified:** temporary SQLite persistence/migration path, duplicate prevention, controlled legacy/Sigma detection, scoring/correlation/incidents/investigation/ATT&CK evidence, backend regression suite, frontend production build.
- **Verified with limitations:** real 548-event dry run (zero detections is expected), Windows collection documentation, frontend API contract integration, local ATT&CK subset, optional ML safeguards.
- **Not verified:** interactive browser session, real production database migration, external STIX refresh, live Sysmon collection, production deployment.
- **Deferred:** a production ML model, complete ATT&CK catalog, browser automation, and a reviewed public release manifest/package.

Release candidate package: **not created**. The worktree contains unreviewed dirty/untracked content and private raw telemetry; create a curated archive only after owner approval, explicitly excluding `.env`, credentials, `.venv`, `node_modules`, `frontend/dist`, SQLite databases, `backend/data/windows_events.json`, temporary files, and unrelated handover material. Final recommendation: suitable for an internal research/demo release after curated packaging and manual browser validation; not recommended as a production security platform.
