# Find SystemHelper persistence

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261203-neural-override-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-03 |
| Report / topic | Unit 42 — Neural Override: The Evolution of a Python RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems |
| Source | [Neural Override: The Evolution of a Python RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) (Unit 42, published 2 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1547.001, T1053.005, T1543.003 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2, AsepValueUpdate, RegGenericValueUpdate, ScheduledTaskRegistered |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

Neural Override may register the reported SystemHelper task, service or Run value, or launch its Python components.

## Query

```cql
// HUNT-ID: CTI-20261203-neural-override-02
// TITLE: Find SystemHelper persistence
// HYPOTHESIS: Neural Override may register the reported SystemHelper task, service or Run value, or launch its Python components.
// ATT&CK: T1547.001, T1053.005, T1543.003 (analyst-mapped)
// SOURCE: https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
// AUTHOR    : krlplm
// Scope persistence and process events; registry collection depends on policy.
in(field=#event_simpleName, values=["ProcessRollup2","AsepValueUpdate","RegGenericValueUpdate","ScheduledTaskRegistered"])
| event_platform=Win
// Match the report’s persistence names and Python components.
| case {
    #event_simpleName=ProcessRollup2 FileName=/^schtasks\.exe$/i CommandLine=/\/create/i CommandLine=/\bSystemHelper(Periodic)?\b/i | hit := "task command";
    #event_simpleName=ProcessRollup2 FileName=/^(sc|powershell|pwsh)\.exe$/i CommandLine=/(\bcreate\b|New-Service)/i CommandLine=/\bSystemHelper\b/i | hit := "service command";
    #event_simpleName=ProcessRollup2 FileName=/^reg\.exe$/i CommandLine=/\badd\b/i CommandLine=/\\Run\b/i CommandLine=/\bSystemHelper\b/i | hit := "Run command";
    #event_simpleName=ProcessRollup2 FileName=/^pythonw?\.exe$/i CommandLine=/(SystemHelper\.py|scada_commander\.py)/i | hit := "Python component";
    #event_simpleName=/^(AsepValueUpdate|RegGenericValueUpdate)$/ RegValueName=/^SystemHelper$/i RegObjectName=/\\Run$/i | hit := "Run value";
    #event_simpleName=ScheduledTaskRegistered TaskName=/(^|\\)SystemHelper(Periodic)?$/i | hit := "task registration";
    *;
  }
// Present reported artifact matches for process-tree review.
| hit=*
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, FileName, CommandLine, RegObjectName, RegValueName, RegStringValue, TaskName, TaskExecCommand, TargetProcessId, ContextProcessId, hit], limit=1000)
```

## Tuning / false positives

SystemHelper is generic; verify the target path and owner.

## Validation

Test with a harmless lab task or Run value and remove the matching filter to confirm collection.

## Triage / next pivots

Inspect the process tree on aid and TargetProcessId; pivot to DNS, network and file events by ContextProcessId, and review host logons ±1h.

## Notes / limitations

Scheduled tasks may use alternate names; this only detects named artifacts.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
