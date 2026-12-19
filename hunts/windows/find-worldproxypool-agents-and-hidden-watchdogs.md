# Find WorldProxyPool agents and hidden watchdogs

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261104-inno-05` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-04 |
| Report / topic | Microsoft — Fake downloads and monetization |
| Source | [Microsoft — Fake-download campaign uses trojanized installers to deliver monetization payloads](https://www.microsoft.com/en-us/security/blog/2026/11/03/fake-download-campaign-uses-trojanized-installers-deliver-monetization-payloads/) · **CVE:** n/a |
| MITRE ATT&CK | T1053.005 Scheduled Task/Job: Scheduled Task; T1564.003 Hide Artifacts: Hidden Window; T1496 Resource Hijacking |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: Falcon event types shown in the first query filter; file telemetry depends on sensor/policy. |
| Recommended window | 24h–7d; use 24h for joins |
| Query cost | low |
| Hit confidence | medium; validate with correlated evidence. |

## Description

If proxyware persisted, agent binaries or hidden noninteractive watchdog PowerShell should execute from its installation tree.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261104-inno-05
// TITLE     : Find WorldProxyPool agents and hidden watchdogs
// HYPOTHESIS: proxyware persisted, agent binaries or hidden noninteractive watchdog PowerShell should execute from its installation tree.
// ATT&CK    : T1053.005 Scheduled Task/Job: Scheduled Task; T1564.003 Hide Artifacts: Hidden Window; T1496 Resource Hijacking
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/11/03/fake-download-campaign-uses-trojanized-installers-deliver-monetization-payloads/
// AUTHOR    : krlplm
// =====================================================================
// Scope Windows execution before component matching.
#event_simpleName=ProcessRollup2 event_platform=Win
// One runtime hypothesis with agent and watchdog manifestations.
| case {
    ImageFileName=/\\Program Files\\WorldProxyPool\\sdk-agent(\.updater)?\.exe$/i | signal := "agent or updater";
    FileName=/^(powershell|pwsh)\.exe$/i CommandLine=/\\Program Files\\WorldProxyPool\\watchdog\.ps1/i CommandLine=/-NonInteractive\b/i CommandLine=/-WindowStyle\s+Hidden\b/i | signal := "hidden watchdog";
    *;
  }
// Drop untagged processes.
| signal=*
// Preserve host identity and pivot fields; missing display fields do not filter rows.
| table([@timestamp, aid, ComputerName, UserName, UserSid, signal, ParentBaseFileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- Confirm authorized proxyware and scheduler ancestry; inspect related tasks.

## Validation

- Not run in Falcon. Retain only event/platform filters as a 1h telemetry control; use `fieldset()` to confirm fields. Restore filters, check editor syntax and known positive examples, then review volume and truncation warnings.

## Triage / next pivots

- Resolve process ancestry on `aid` + `TargetProcessId`/`ParentProcessId`; attribute DNS, network and writes on `aid` + `ContextProcessId`. Review logons ±1h and correlate source-specific web or installation evidence.

## Notes / limitations

- Abbreviated PowerShell switches or relocated components can evade the specific branch. Resource hijacking requires evidence of unauthorized use.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
