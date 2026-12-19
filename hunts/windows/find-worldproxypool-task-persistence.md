# Find WorldProxyPool task persistence

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261104-inno-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-04 |
| Report / topic | Microsoft — Fake downloads and monetization |
| Source | [Microsoft — Fake-download campaign uses trojanized installers to deliver monetization payloads](https://www.microsoft.com/en-us/security/blog/2026/11/03/fake-download-campaign-uses-trojanized-installers-deliver-monetization-payloads/) · **CVE:** n/a |
| MITRE ATT&CK | T1053.005 Scheduled Task/Job: Scheduled Task; T1496 Resource Hijacking |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: Falcon event types shown in the first query filter; file telemetry depends on sensor/policy. |
| Recommended window | 24h–7d; use 24h for joins |
| Query cost | low |
| Hit confidence | medium; validate with correlated evidence. |

## Description

If WorldProxyPool established persistence, its named tasks should appear in registration or schtasks creation/run activity.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261104-inno-04
// TITLE     : Find WorldProxyPool task persistence
// HYPOTHESIS: WorldProxyPool established persistence, its named tasks should appear in registration or schtasks creation/run activity.
// ATT&CK    : T1053.005 Scheduled Task/Job: Scheduled Task; T1496 Resource Hijacking
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/11/03/fake-download-campaign-uses-trojanized-installers-deliver-monetization-payloads/
// AUTHOR    : krlplm
// =====================================================================
// Include registration plus immediate task-start attempts.
#event_simpleName=/^(ScheduledTaskRegistered|ProcessRollup2)$/ event_platform=Win
// Branches contain only filters and assignments.
| case {
    #event_simpleName=ScheduledTaskRegistered TaskName=/^\\?WorldProxyPool(Agent|Watchdog|Updater)$/i | signal := "task registered";
    #event_simpleName=ProcessRollup2 FileName=/^schtasks\.exe$/i CommandLine=/\/(create|run)\b/i CommandLine=/\bWorldProxyPool(Agent|Watchdog|Updater)\b/i | signal := "task create or run";
    *;
  }
// Retain only the source-specific persistence mechanism.
| signal=*
// Preserve host identity and pivot fields; missing display fields do not filter rows.
| table([@timestamp, aid, ComputerName, UserName, signal, TaskName, TaskExecCommand, TaskExecArguments, TaskXml, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- Approved proxyware may use identical tasks; validate installation consent and author.

## Validation

- Not run in Falcon. Retain only event/platform filters as a 1h telemetry control; use `fieldset()` to confirm fields. Restore filters, check editor syntax and known positive examples, then review volume and truncation warnings.

## Triage / next pivots

- Resolve process ancestry on `aid` + `TargetProcessId`/`ParentProcessId`; attribute DNS, network and writes on `aid` + `ContextProcessId`. Review logons ±1h and correlate source-specific web or installation evidence.

## Notes / limitations

- TaskXml can confirm SYSTEM/highest privileges and startup, five-minute watchdog or hourly updater cadence. /Run is an attempt, not proof of execution.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
