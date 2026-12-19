# Find the reported scheduled task

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261127-softwareok-05` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-27 |
| Report / topic | ASEC — Software Supply Chain Attack via the Official SoftwareOK Website: Tampering with Q-Dir and DesktopOK Installation Files |
| Source | [Software Supply Chain Attack via the Official SoftwareOK Website: Tampering with Q-Dir and DesktopOK Installation Files](https://asec.ahnlab.com/en/96827/) (ASEC, 2026-11-26) · **CVE:** n/a |
| MITRE ATT&CK | T1053.005 Scheduled Task (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ScheduledTaskRegistered, ProcessRollup2 |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | high |

## Description

If the RAT established persistence, task registration or a schtasks.exe creation command may reference \UPnp\MicrosoftEdge_dcntel.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261127-softwareok-05
// TITLE     : Find the reported scheduled task
// HYPOTHESIS: If the RAT established persistence, task registration or a schtasks.exe creation command may reference \UPnp\MicrosoftEdge_dcntel.
// ATT&CK    : T1053.005 Scheduled Task
// SOURCE    : https://asec.ahnlab.com/en/96827/
// AUTHOR    : krlplm
// =====================================================================
// Scope task registrations and process starts.
in(field=#event_simpleName, values=["ScheduledTaskRegistered","ProcessRollup2"])
| event_platform=Win
// VERIFY FIELD: ScheduledTaskRegistered event and TaskName, TaskExecCommand, TaskExecArguments, TaskAuthor in Event Data Dictionary.
// Detect registration or explicit schtasks creation.
| case {
    #event_simpleName=ScheduledTaskRegistered TaskName=/^\\?UPnp\\MicrosoftEdge_dcntel$/i | activity := "task registered";
    #event_simpleName=ProcessRollup2 FileName=/^schtasks\.exe$/i CommandLine=/\/create([\s"]|$)/i CommandLine=/\\UPnp\\MicrosoftEdge_dcntel([\s"]|$)/i | activity := "schtasks create";
    *;
  }
// Present either form with the task action and creator context.
| activity=*
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, activity, TaskName, TaskAuthor, TaskExecCommand, TaskExecArguments, FileName, CommandLine, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Confirm task action and creator; authorized testing can reproduce this name.

## Validation

- Paste into Falcon over 1h and check syntax; remove the identifying filters to confirm event coverage. Inspect task event `fieldset()` and safely test registration on a test host. These queries were not run against a Falcon tenant.

## Triage / next pivots

- Pivot on `aid` and process IDs to the process tree, DNS, connections and file writes; inspect host logons around the event (±1h).

## Notes / limitations

- Task event collection and fields vary; schtasks is only one creation mechanism.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
