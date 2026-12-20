# Selective open-source integration

| Upstream | Exact component required | Integration method | Excluded |
|---|---|---|---|
| python-evtx | EVTX record/XML reader | `app/ingestion/evtx.py`, optional runtime dependency | CLI tools, alternate storage |
| OSSEM | field naming and normalized Windows concepts | normalization aliases and preserved raw `Data` fields | full dictionary checkout |
| Sysmon Modular | recommended process/network/registry/file collection scope | `docs/WINDOWS_COLLECTION.md` | configuration generator |
| Sigma | three Windows rule concepts and metadata shape | local curated Sigma-compatible YAML | full rule corpus |
| pySigma | rule parsing ecosystem | required parser dependency; event evaluation remains our adapter | converters/backends |
| OSSEM-DM | entity relationships | host/process/PID/logon-aware correlation | external runtime |
| Hayabusa | benchmark/reference only | documentation only | AGPL implementation |
| ATT&CK STIX | attack-pattern schema | dependency-free selected-bundle loader and Navigator export | full STIX bundle |
| ATT&CK Navigator | layer JSON format | `/api/mitre/navigator` | Navigator UI |
| Timesketch | timeline/investigation concepts | existing timeline/report contract | service infrastructure |
| OTRF/Splunk datasets | reproducibility guidance | provenance template only | bulk datasets |
| Atomic Red Team | controlled test references | safety documentation only | automatic execution |

Licenses: python-evtx is Apache-2.0; Sigma rules are under DRL 1.1; ATT&CK data carries MITRE attribution and terms. The checked-in rules are original CyberSentinel-X rules in Sigma-compatible format, not copied upstream rule text.
