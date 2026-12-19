# Find reported DLL loads from staging locations

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261124-oxloader-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-24 |
| Report / topic | Malwarebytes — OXLoader abuses DLL hijacking to distribute different malware families |
| Source | [OXLoader abuses DLL hijacking to distribute different malware families](https://www.malwarebytes.com/blog/threat-intel/2026/11/oxloader-abuses-dll-hijacking-to-distribute-different-malware-families) (Malwarebytes, 2026-11-23) · **CVE:** n/a |
| MITRE ATT&CK | T1574.002 DLL Side-Loading (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ImageHash` |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If the reported OXLoader side-loading chain ran from its ProgramData staging directory, ImageHash may record UnityPlayer.dll or awindows.storage.dll loaded from that directory.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261124-oxloader-03
// TITLE     : Find reported DLL loads from staging locations
// HYPOTHESIS: If the reported OXLoader side-loading chain ran from its ProgramData staging directory, ImageHash may record UnityPlayer.dll or awindows.storage.dll loaded from that directory.
// ATT&CK    : T1574.002 DLL Side-Loading (analyst-mapped)
// SOURCE    : https://www.malwarebytes.com/blog/threat-intel/2026/11/oxloader-abuses-dll-hijacking-to-distribute-different-malware-families
// AUTHOR    : krlplm
// =====================================================================
// Scope to Windows module-load hash telemetry.
#event_simpleName=ImageHash event_platform=Win
// Behavioral match for the source's ProgramData staging and named DLLs.
| ImageFileName=/\\ProgramData\\[^\\]+\\(unityplayer\.dll|awindows\.storage\.dll)$/i
// Preserve the loading process identifier for attribution.
| table([@timestamp, aid, ComputerName, ImageFileName, MD5HashData, SHA256HashData, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Legitimate applications can load UnityPlayer.dll from ProgramData; verify executable, module signature and surrounding files.

## Validation

- Remove the path filter and verify ImageHash and ImageFileName coverage. Check syntax in Falcon over 1h and use `fieldset()` to confirm fields.

## Triage / next pivots

- Resolve ContextProcessId to the loader and inspect its process tree, adjacent manifest.json, RunOnce values and network connections.

## Notes / limitations

- A DLL load alone does not prove hijacking, injection or malicious content; ImageHash coverage depends on sensor policy.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
