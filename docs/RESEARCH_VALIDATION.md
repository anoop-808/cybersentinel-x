# Research and validation boundary

The application supports reproducible JSON/CSV/EVTX ingestion and deterministic unit tests. A dataset evaluation must record dataset URL/commit, selected channels, parser version, rule bundle version, timestamp, and ground truth policy before reporting precision, recall, or F1. No accuracy or performance claim is made by this repository.

OTRF Security Datasets and Splunk Attack Data are reference sources for future, selective fixtures; bulk downloads are intentionally excluded. Atomic Red Team tests are not invoked by the application and must only be run manually in an isolated Windows lab with explicit operator approval.
