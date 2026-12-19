# Find Homa loader command fragments

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261125-volant-05` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-25 |
| Report / topic | Check Point Research, Volant Manticore: Flying Under the Radar |
| Source | [Check Point Research, Volant Manticore: Flying Under the Radar](https://research.checkpoint.com/2026/volant-manticore-flying-under-the-radar/) · **CVE:** n/a |
| MITRE ATT&CK | T1059.001, T1059.007 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

Homa stage 1 may expose 185.205.187.109:8000 in a PowerShell command line, stage 2 may expose Add-Type with the JScript/JavaScript language option, and the RMM cradle may show Invoke-WebRequest to remote.medochomie.com writing %TEMP%\Install-Remotely.ps1.

## Query

```cql
// HUNT-ID: CTI-20261125-volant-05
// TITLE: Find Homa loader command fragments
// HYPOTHESIS: Homa stage 1 may expose 185.205.187.109:8000 in a PowerShell command line, stage 2 may expose Add-Type with the JScript/JavaScript language option, and the RMM cradle may show Invoke-WebRequest to remote.medochomie.com writing %TEMP%\Install-Remotely.ps1.
// ATT&CK: T1059.001, T1059.007 (analyst-mapped)
// SOURCE: https://research.checkpoint.com/2026/volant-manticore-flying-under-the-radar/
// AUTHOR    : krlplm
// [1] Scope to PowerShell execution.
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(powershell|pwsh)\.exe$/i
// [2] Match visible Homa stage fragments; in-memory content may be absent.
| case { CommandLine=/185\.205\.187\.109:8000/i | signal := "stage 1 endpoint"; CommandLine=/add-type/i CommandLine=/(jscript|javascript)/i | signal := "JScript compilation"; CommandLine=/remote\.medochomie\.com\/api\/ClientDownloads/i | signal := "RMM installer cradle"; CommandLine=/Install-Remotely\.ps1/i | signal := "Install-Remotely.ps1 execution"; *; }
| signal=*
// [3] Inspect execution context.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, TargetProcessId, signal], limit=1000)
```

## Tuning / false positives

- PowerShell script bodies and WinHttp COM usage may be in memory and absent from command lines; use AMSI/PowerShell logs if available. Add-Type with JScript has legitimate uses.

## Validation

- Run the event and platform scope without the behavioral or IOC filter and use `fieldset()` to confirm expected fields and telemetry before interpreting zero results.

## Triage / next pivots

- Pivot by `aid` and process IDs to the process tree, DNS, network and file activity, and review host logons within ±1 hour.

## Notes / limitations

- Telemetry depends on sensor platform, policy, retention and process visibility; corroborate hits with relevant application or network logs.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
