# Find the named persistence task

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261202-tclbanker-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-02 |
| Report / topic | Flashpoint — TCLBanker |
| Source | [TCLBanker: Inside a Sophisticated Banking Trojan Targeting Brazilian Financial Institutions](https://flashpoint.io/blog/tclbanker-inside-a-sophisticated-banking-trojan/) (Flashpoint) · **CVE:** n/a |
| MITRE ATT&CK | T1053.005 Scheduled Task (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ScheduledTaskRegistered`, `ProcessRollup2`, `FileCreateInfo`† |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If TCLBanker established persistence, we expect a hidden logon scheduled task named RuntimeOptimizeService in ScheduledTaskRegistered, a process command line naming it, or a task file \Windows\System32\Tasks\RuntimeOptimizeService.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261202-tclbanker-02
// TITLE     : Find the named persistence task
// HYPOTHESIS: If TCLBanker established persistence, we expect a hidden logon scheduled task named RuntimeOptimizeService in ScheduledTaskRegistered, a process command line naming it, or a task file \Windows\System32\Tasks\RuntimeOptimizeService.
// ATT&CK    : T1053.005 Scheduled Task
// SOURCE    : https://flashpoint.io/blog/tclbanker-inside-a-sophisticated-banking-trojan/
// AUTHOR    : krlplm
// =====================================================================
// TELEMETRY: task registration and file-create coverage varies by sensor policy.
// VERIFY FIELD: ScheduledTaskRegistered, TaskName and FileCreateInfo in Event Data Dictionary.
in(field=#event_simpleName, values=["ScheduledTaskRegistered","ProcessRollup2","FileCreateInfo"])
| event_platform=Win
// Match the source task name in registration, task creation command or task file.
| case {
    #event_simpleName=ScheduledTaskRegistered TaskName=/(^|\\)RuntimeOptimizeService$/i | artifact := "registration";
    // Any process command line naming the task (schtasks /create|-create, PowerShell Register-ScheduledTask, etc.)
    #event_simpleName=ProcessRollup2 CommandLine=/RuntimeOptimizeService/i | artifact := "command line names task";
    #event_simpleName=FileCreateInfo TargetFileName=/\\Windows\\System32\\Tasks\\RuntimeOptimizeService$/i | artifact := "task file";
    *;
  }
// Retain only matching artifacts.
| artifact=*
// Show registration details or process/file context, when available.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, artifact, TaskName, TaskExecCommand, TaskExecArguments, TaskXml, FileName, CommandLine, TargetFileName, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Check the task action and provenance; a name match alone is not conclusive.

## Validation

- In Falcon, check syntax over 1h, remove the matching filters to confirm event coverage, and use `fieldset()` to check the fields. Test a benign uniquely named task in an authorized lab and verify task registration visibility.

## Triage / next pivots

- Pivot on `aid` and process IDs to the process tree, related file writes and DNS/network events; review host logons within ±1h and relevant application logs.

## Notes / limitations

- FileCreateInfo† and task fields require dictionary validation. Task XML and trigger visibility vary; absence of schtasks.exe does not exclude API-created tasks.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
