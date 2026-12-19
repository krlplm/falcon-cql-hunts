# Find user-directory C# compilation

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261205-roblox-ext-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-05 |
| Report / topic | Check Point Research — Hidden Infostealers in Browser Extensions: A YouTube Campaign Targeting Roblox Players |
| Source | [Hidden Infostealers in Browser Extensions: A YouTube Campaign Targeting Roblox Players](https://research.checkpoint.com/2026/hidden-infostealers-in-browser-extensions-a-youtube-campaign-targeting-roblox-players/) (Check Point Research, 4 December 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1027.004 Compile After Delivery, T1059.001 PowerShell (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If a launcher compiles a cookie collector after delivery, csc.exe may compile source from a user Temp or AppData directory under a script or shell parent.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261205-roblox-ext-04
// TITLE     : Find user-directory C# compilation
// HYPOTHESIS: If a launcher compiles a cookie collector after delivery, csc.exe may compile source from a user Temp or AppData directory under a script or shell parent.
// ATT&CK    : T1027.004 Compile After Delivery, T1059.001 PowerShell
// SOURCE    : https://research.checkpoint.com/2026/hidden-infostealers-in-browser-extensions-a-youtube-campaign-targeting-roblox-players/
// AUTHOR    : krlplm
// =====================================================================
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^csc\.exe$/i // Focus on the compiler used by the reported launcher.
| ParentBaseFileName=/^(powershell|pwsh|cmd|wscript|cscript|javaw|node)\.exe$/i // Generic behavioral parents, not report IOCs.
| CommandLine=/\\(Temp|AppData\\Local)\\[^"\r\n]{0,500}\.cs([\s"]|$)/i // Source in a user-writable location.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000) // Retain the process chain.
```

## Tuning / false positives

- Developer builds and software installers compile code in temporary directories. Baseline by parent and full image path; compile commands may omit the source path.

## Validation

- In Falcon, check syntax over 1h; remove the matching filters to confirm scoped telemetry and use `fieldset()` to verify fields. Where authorized, validate with representative test activity.

## Triage / next pivots

- Review the process tree using `aid` and process IDs; pivot to DNS, network, file and logon activity around the hit and inspect relevant application logs.

## Notes / limitations

- Telemetry and fields vary by sensor and policy; a zero result does not establish absence. Investigate context before attributing a hit to this report.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
