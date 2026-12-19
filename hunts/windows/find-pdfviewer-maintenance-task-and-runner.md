# Find PDFViewer maintenance task and runner

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261209-clickfix-opencode-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-09 |
| Source | [ClickFix campaign targets crypto users with AI coding agent](https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/) (Microsoft Threat Intelligence, 2026-12-08) |
| MITRE ATT&CK | T1053.005 Scheduled Task; T1059.001 PowerShell; T1564.003 Hidden Window (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ScheduledTaskRegistered, ProcessRollup2` |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

The installer will register PDFViewerMaintenance or execute commands naming that task or the PDFViewer maintenance and AI runner scripts.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261209-clickfix-opencode-04
// TITLE     : Find PDFViewer maintenance task and runner
// HYPOTHESIS: The installer will register PDFViewerMaintenance or execute commands naming that task or the PDFViewer maintenance and AI runner scripts.
// ATT&CK    : T1053.005 Scheduled Task; T1059.001 PowerShell; T1564.003 Hidden Window (analyst-mapped)
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/
// AUTHOR    : krlplm
// =====================================================================
// [1] Inspect task registration and process execution independently.
#event_simpleName=/^(ScheduledTaskRegistered|ProcessRollup2)$/ event_platform=Win
// [2] Match the reported task name or script paths.
| case {
    #event_simpleName=ScheduledTaskRegistered TaskName=/(^|\\)PDFViewerMaintenance$/i | reason := "task registration";
    #event_simpleName=ScheduledTaskRegistered TaskExecCommand=/\\PDFViewer\\(run-ai\.ps1|maintenance\\maintenance\.ps1)/i | reason := "task executable";
    #event_simpleName=ScheduledTaskRegistered TaskExecArguments=/\\PDFViewer\\(run-ai\.ps1|maintenance\\maintenance\.ps1)/i | reason := "task arguments";
    #event_simpleName=ProcessRollup2 CommandLine=/(PDFViewerMaintenance|\\PDFViewer\\run-ai\.ps1|\\PDFViewer\\maintenance\\maintenance\.ps1)/i | reason := "task or script command";
    *;
  }
| reason=*
// [3] Present task details and process context.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, TaskName, TaskExecCommand, TaskExecArguments, TaskAuthor, FileName, ParentBaseFileName, CommandLine, TargetProcessId, reason], limit=1000)
```

## Tuning / false positives

- Review approved administration and known software against the user and host baseline.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to verify event fields, then check a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs to the process tree, associated file, DNS and network events, and nearby logons.

## Notes / limitations

- Task registration through APIs may lack a task name in process command lines; task telemetry and full action fields vary by policy.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
