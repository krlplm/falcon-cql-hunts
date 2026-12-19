# Find reported launcher artifacts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261205-roblox-ext-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-05 |
| Report / topic | Check Point Research — Hidden Infostealers in Browser Extensions: A YouTube Campaign Targeting Roblox Players |
| Source | [Hidden Infostealers in Browser Extensions: A YouTube Campaign Targeting Roblox Players](https://research.checkpoint.com/2026/hidden-infostealers-in-browser-extensions-a-youtube-campaign-targeting-roblox-players/) (Check Point Research, 4 December 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1027.004 Compile After Delivery, T1555.003 Credentials from Web Browsers, T1105 Ingress Tool Transfer (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2`, `NewExecutableWritten`, `NewScriptWritten` |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If the reported launcher executes its cookie collector or downloads its payload, process commands or file writes may contain CookieDump or the named launcher directories.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261205-roblox-ext-03
// TITLE     : Find reported launcher artifacts
// HYPOTHESIS: If the reported launcher executes its cookie collector or downloads its payload, process commands or file writes may contain CookieDump or the named launcher directories.
// ATT&CK    : T1027.004 Compile After Delivery, T1555.003 Credentials from Web Browsers, T1105 Ingress Tool Transfer
// SOURCE    : https://research.checkpoint.com/2026/hidden-infostealers-in-browser-extensions-a-youtube-campaign-targeting-roblox-players/
// AUTHOR    : krlplm
// =====================================================================
in(field=#event_simpleName, values=["ProcessRollup2","NewExecutableWritten","NewScriptWritten"])
| event_platform=Win // Include process and file artifacts.
| case {
    #event_simpleName=ProcessRollup2 FileName=/^csc\.exe$/i CommandLine=/(^|[\\\/\s"=:])(CookieDump\.cs|CookieDump\.exe)([\s"\/]|$)/i | artifact := "compiler";
    #event_simpleName=ProcessRollup2 ImageFileName=/\\AppData\\Local\\RobloxPlayerLauncher\\RobloxPlayerBeta\.exe$/i | artifact := "payload";
    TargetFileName=/\\AppData\\Local\\RobloxPlayerLauncher\\RobloxPlayerBeta\.exe$/i | artifact := "payload-write";
    TargetFileName=/\\AppData\\Local\\(multiroblox|rbxmulti)\\/i | artifact := "launcher-write";
    *;
  }
| artifact=* // Keep reported artifacts.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, artifact, FileName, ImageFileName, TargetFileName, CommandLine, TargetProcessId, ContextProcessId], limit=1000) // Preserve source event context.
```

## Tuning / false positives

- Legitimate software may use similar names. The RobloxPlayerLauncher directory matters: the normal Roblox player commonly runs from Roblox\Versions. Redirection of LOCALAPPDATA may change paths.

## Validation

- In Falcon, check syntax over 1h; remove the matching filters to confirm scoped telemetry and use `fieldset()` to verify fields. Where authorized, validate with representative test activity.

## Triage / next pivots

- Review the process tree using `aid` and process IDs; pivot to DNS, network, file and logon activity around the hit and inspect relevant application logs.

## Notes / limitations

- Telemetry and fields vary by sensor and policy; a zero result does not establish absence. Investigate context before attributing a hit to this report.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
