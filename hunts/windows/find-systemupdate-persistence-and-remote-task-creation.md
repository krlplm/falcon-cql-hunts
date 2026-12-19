# Find SystemUpdate persistence and remote task creation

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261103-cyberstrikeai-05` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-03 |
| Report / topic | Kaspersky Securelist — CyberStrikeAI in the wild: the use of AI in real-world attacks on organizations |
| Source | [CyberStrikeAI in the wild: the use of AI in real-world attacks on organizations](https://securelist.com/tr/cyberstrikeai-attacks/121715/) (Kaspersky Securelist, date not stated in source text) · **CVE:** n/a |
| MITRE ATT&CK | T1053.005 Scheduled Task, T1547.001 Registry Run Keys / Startup Folder (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2`, `ScheduledTaskRegistered`, `AsepValueUpdate`, `RegGenericValueUpdate` |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If the reported persistence or task-based remote execution was attempted, we expect SystemUpdate task/Run artifacts or remote schtasks creation.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261103-cyberstrikeai-05
// TITLE     : Find SystemUpdate persistence and remote task creation
// HYPOTHESIS: If the reported persistence or task-based remote execution was attempted, we expect SystemUpdate task/Run artifacts or remote schtasks creation.
// ATT&CK    : T1053.005 Scheduled Task, T1547.001 Registry Run Keys / Startup Folder
// SOURCE    : https://securelist.com/tr/cyberstrikeai-attacks/121715/
// AUTHOR    : krlplm
// =====================================================================
// Scope task and registry persistence telemetry
#event_simpleName=/^(ProcessRollup2|ScheduledTaskRegistered|AsepValueUpdate|RegGenericValueUpdate)$/ event_platform=Win
| case { // Separate manifestations of persistence and task-based remote execution
    #event_simpleName=ScheduledTaskRegistered TaskName=/^\\?SystemUpdate$/i | hit := "registered-task";
    #event_simpleName=ProcessRollup2 FileName=/^schtasks\.exe$/i CommandLine=/\/create\b/i CommandLine=/\/s\s+\S+/i | hit := "remote-task-create";
    #event_simpleName=ProcessRollup2 FileName=/^schtasks\.exe$/i CommandLine=/\/create\b/i CommandLine=/\/tn\s+"?\\?SystemUpdate([\s"]|$)/i | hit := "named-task-create";
    #event_simpleName=/^(AsepValueUpdate|RegGenericValueUpdate)$/ RegObjectName=/\\Software\\Microsoft\\Windows\\CurrentVersion\\Run$/i RegValueName=/^SystemUpdate$/i | hit := "run-value";
    *;
}
| hit=* // Keep task/Run establishment evidence
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, hit, CommandLine, TaskName, TaskExecCommand, TaskExecArguments, RegObjectName, RegValueName, RegStringValue, TargetProcessId, ContextProcessId], limit=1000) // Preserve task actions and Run value data
```

## Tuning / false positives

- SystemUpdate is common and approved software deployment creates remote tasks. Inspect action path, source host, account and change record.

## Validation

- Offline review only; Falcon execution and positive tests remain pending. Run the event/platform scope alone over 1h and append `| fieldset()` to confirm referenced fields and telemetry. Restore filters, check editor syntax and verify an authorized known-positive event before operational use.

## Triage / next pivots

- Pivot on aid plus TargetProcessId (execution), or ContextProcessId (other events) to ProcessRollup2.TargetProcessId. Inspect parents/children, DNS/network, file writes and logons ±1h. Never use OS PID as a durable join key.

## Notes / limitations

- COM-created tasks can lack schtasks.exe but may appear in ScheduledTaskRegistered. Policy controls registry/task coverage. The reported Run alternative is HKCU; this tail also surfaces equivalent machine-hive values.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
