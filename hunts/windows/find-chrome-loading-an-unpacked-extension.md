# Find Chrome loading an unpacked extension

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261205-roblox-ext-05` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-05 |
| Report / topic | Check Point Research — Hidden Infostealers in Browser Extensions: A YouTube Campaign Targeting Roblox Players |
| Source | [Hidden Infostealers in Browser Extensions: A YouTube Campaign Targeting Roblox Players](https://research.checkpoint.com/2026/hidden-infostealers-in-browser-extensions-a-youtube-campaign-targeting-roblox-players/) (Check Point Research, 4 December 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1176.001 Browser Extensions, T1204.002 Malicious File (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If a user loads a sideloaded extension from a staging directory through a command line, Chrome may start with a load-extension argument referencing Downloads or Temp.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261205-roblox-ext-05
// TITLE     : Find Chrome loading an unpacked extension
// HYPOTHESIS: If a user loads a sideloaded extension from a staging directory through a command line, Chrome may start with a load-extension argument referencing Downloads or Temp.
// ATT&CK    : T1176.001 Browser Extensions, T1204.002 Malicious File
// SOURCE    : https://research.checkpoint.com/2026/hidden-infostealers-in-browser-extensions-a-youtube-campaign-targeting-roblox-players/
// AUTHOR    : krlplm
// =====================================================================
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^chrome\.exe$/i // Restrict to the browser in the source.
| CommandLine=/--load-extension[=\s][^\r\n]{0,500}\\(Downloads|Temp)\\/i // Behavioral staging path, not an IOC.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, TargetProcessId], limit=1000) // Preserve the loaded path.
```

## Tuning / false positives

- Developer mode drag-and-drop need not use --load-extension, so this is only an adjacent behavior and will miss the reported default installation. Browser testing and legitimate developers can match.

## Validation

- In Falcon, check syntax over 1h; remove the matching filters to confirm scoped telemetry and use `fieldset()` to verify fields. Where authorized, validate with representative test activity.

## Triage / next pivots

- Review the process tree using `aid` and process IDs; pivot to DNS, network, file and logon activity around the hit and inspect relevant application logs.

## Notes / limitations

- Telemetry and fields vary by sensor and policy; a zero result does not establish absence. Investigate context before attributing a hit to this report.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
