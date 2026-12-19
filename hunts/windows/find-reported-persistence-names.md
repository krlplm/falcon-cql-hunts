# Find reported persistence names

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261203-hts-backdoors-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-03 |
| Report / topic | ASEC — What Are the Two Backdoors Hidden in the Stock Trading Program? |
| Source | [What Are the Two Backdoors Hidden in the Stock Trading Program?](https://asec.ahnlab.com/en/96898/) (ASEC, date not specified in source text) · **CVE:** n/a |
| MITRE ATT&CK | T1547.001, T1053.005 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: AsepValueUpdate, RegGenericValueUpdate, ScheduledTaskRegistered, ProcessRollup2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

Ratrsdoor may register the WmiApSrv Run value and Quicdoor may register the FailureDetector task.

## Query

```cql
// HUNT-ID: CTI-20261203-hts-backdoors-02
// TITLE: Find reported persistence names
// HYPOTHESIS: Ratrsdoor may register the WmiApSrv Run value and Quicdoor may register the FailureDetector task.
// ATT&CK: T1547.001, T1053.005 (analyst-mapped)
// SOURCE: https://asec.ahnlab.com/en/96898/
// AUTHOR    : krlplm
// Scope persistence telemetry and registration commands.
in(field=#event_simpleName, values=["AsepValueUpdate","RegGenericValueUpdate","ScheduledTaskRegistered","ProcessRollup2"])
| event_platform=Win
// Match source-reported task or Run value names.
| case {
    #event_simpleName=/^(AsepValueUpdate|RegGenericValueUpdate)$/ RegObjectName=/\\Run$/i RegValueName=/^WmiApSrv$/i | hit := "Run value";
    #event_simpleName=ScheduledTaskRegistered TaskName=/(^|\\)FailureDetector$/i | hit := "task";
    #event_simpleName=ProcessRollup2 FileName=/^schtasks\.exe$/i CommandLine=/\/create/i CommandLine=/\bFailureDetector\b/i | hit := "task command";
    // Review fix: Ratrsdoor falls back to a different task name, so also match any task or Run value pointing at the reported copy paths.
    #event_simpleName=ScheduledTaskRegistered TaskExecCommand=/\\Microsoft\\WMI\\(WmiApSrv|FailureDetector)\.exe/i | hit := "task target path";
    #event_simpleName=/^(AsepValueUpdate|RegGenericValueUpdate)$/ RegStringValue=/\\Microsoft\\WMI\\(WmiApSrv|FailureDetector)\.exe/i | hit := "Run target path";
    #event_simpleName=ProcessRollup2 FileName=/^schtasks\.exe$/i CommandLine=/\/create/i CommandLine=/\\Microsoft\\WMI\\(WmiApSrv|FailureDetector)\.exe/i | hit := "task command path";
    *;
  }
// Preserve persistence targets for validation.
| hit=*
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, RegObjectName, RegValueName, RegStringValue, TaskName, TaskExecCommand, CommandLine, ContextProcessId, hit], limit=1000)
```

## Tuning / false positives

Review target paths, particularly user AppData; names alone are not conclusive.

## Validation

Create a benign lab task or Run value and check event collection.

## Triage / next pivots

Inspect the process tree on aid and TargetProcessId; pivot to DNS, network and file events by ContextProcessId, and review host logons ±1h.

## Notes / limitations

Ratrsdoor can select another task name; registry telemetry depends on policy.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
