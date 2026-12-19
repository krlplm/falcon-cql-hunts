# Find OneDrive-themed persistence tasks

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261031-asec-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-31 |
| Report / topic | ASEC — September 2026 Threat Trend Report on APT Attacks (South Korea) |
| Source | [September 2026 Threat Trend Report on APT Attacks (South Korea)](https://asec.ahnlab.com/en/96295/) (ASEC, September 2026 reporting period) · **CVE:** n/a |
| MITRE ATT&CK | T1053.005 Scheduled Task; T1036 Masquerading (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ScheduledTaskRegistered |
| Recommended window | 24h initially; widen to 7d after tuning |
| Query cost | low |
| Hit confidence | medium |

## Description

If Type A persists using a OneDrive update disguise, task registration should combine update-themed naming with a staged or interpreter action.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261031-asec-02
// TITLE     : Find OneDrive-themed persistence tasks
// HYPOTHESIS: If Type A persists using a OneDrive update disguise, task registration should combine update-themed naming with a staged or interpreter action.
// ATT&CK    : T1053.005 Scheduled Task; T1036 Masquerading (analyst-mapped)
// SOURCE    : https://asec.ahnlab.com/en/96295/
// AUTHOR    : krlplm
// =====================================================================
// Inspect task creation regardless of the registration tool.
#event_simpleName=ScheduledTaskRegistered event_platform=Win
// Match the reported disguise without inventing an exact task-name IOC.
| TaskName=/onedrive/i
// Require update semantics to reduce unrelated tasks.
| TaskName=/updat/i
// Retain tasks whose action suggests staging or interpreter execution.
| (TaskExecCommand=/(\\ProgramData\\|\\Temp\\|%ProgramData%|%TEMP%|autoit|powershell|pwsh)/i OR TaskExecArguments=/(\\ProgramData\\|\\Temp\\|%ProgramData%|%TEMP%|autoit|powershell|pwsh)/i)
// Show the full action for comparison with legitimate OneDrive tasks.
| table([@timestamp, aid, ComputerName, TaskName, TaskAuthor, TaskExecCommand, TaskExecArguments, TaskXml], limit=1000)
```

## Tuning / false positives

- Compare legitimate OneDrive updater actions before excluding a validated task-name plus action-path combination.

## Validation

- Not run against Falcon. Parse over 1h in the console; remove detection filters to confirm scoped events exist, then use `fieldset()` to verify required fields. Confirm a known positive and inspect result/truncation warnings before widening.

## Triage / next pivots

- Pivot on aid plus Falcon process IDs: child ParentProcessId to parent TargetProcessId; event ContextProcessId to PR2 TargetProcessId. Review DNS/network, file writes and logons ±1h. For tasks, resolve the action to PR2 on the same aid. Confirm source-specific evidence in the notes below.

## Notes / limitations

- This detects persistence, not a LNK click. Review preceding PowerShell NCFO/BCFO extraction, AutoIt execution and ProgramData/TEMP writes. TaskAuthor is retained because a task event need not contain the executing UserName. // TELEMETRY: task registration coverage varies.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
