# Technical references

Use official documentation as the source of truth and re-check it before final paper submission because product and ATT&CK content changes.

## Microsoft Windows event collection

- PowerShell `Get-WinEvent`: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent
  - Describes querying Windows Event Log/ETW records, filters and the possibility of permission errors.
- Sysmon: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
  - Documents Sysmon collection capabilities and event types, including process creation and network connection events; process GUIDs assist correlation.
- Read/tune Sysmon events: https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/read-tune-sysmon-events
- Windows Security Event 4688: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688
  - Process creation. Command-line field availability depends on audit policy configuration.
- Include command line in process creation events: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-auditsettings
- PowerShell logging on Windows: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows

## MITRE ATT&CK

- Enterprise techniques: https://attack.mitre.org/techniques/
- T1059.001 PowerShell: https://attack.mitre.org/techniques/T1059/001/
- T1105 Ingress Tool Transfer: https://attack.mitre.org/techniques/T1105/
- T1547.001 Registry Run Keys / Startup Folder: https://attack.mitre.org/techniques/T1547/001/
- T1071.001 Web Protocols: https://attack.mitre.org/techniques/T1071/001/

## Machine-learning evaluation

- scikit-learn model evaluation: https://scikit-learn.org/stable/modules/model_evaluation.html
- Confusion matrix: https://scikit-learn.org/stable/modules/generated/sklearn.metrics.confusion_matrix.html

## Notes for citation in the research paper

- Cite the specific version/retrieval date of MITRE ATT&CK used in the study.
- Cite dataset papers/data portals and describe access date, version, license and preprocessing.
- Cite the exact ML library/version and model implementation.
- References in this handover are starting points; the final paper should use its required citation style and a complete bibliography.
