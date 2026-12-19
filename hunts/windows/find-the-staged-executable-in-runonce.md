# Find the staged executable in RunOnce

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261124-oxloader-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-24 |
| Report / topic | Malwarebytes — OXLoader abuses DLL hijacking to distribute different malware families |
| Source | [OXLoader abuses DLL hijacking to distribute different malware families](https://www.malwarebytes.com/blog/threat-intel/2026/11/oxloader-abuses-dll-hijacking-to-distribute-different-malware-families) (Malwarebytes, 2026-11-23) · **CVE:** n/a |
| MITRE ATT&CK | T1547.001 Registry Run Keys / Startup Folder (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `AsepValueUpdate`, `RegGenericValueUpdate` |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If the analyzed OXLoader chain installed its RunOnce persistence, registry telemetry may show fl studio pro.exe under a ProgramData subdirectory as the value data.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261124-oxloader-04
// TITLE     : Find the staged executable in RunOnce
// HYPOTHESIS: If the analyzed OXLoader chain installed its RunOnce persistence, registry telemetry may show fl studio pro.exe under a ProgramData subdirectory as the value data.
// ATT&CK    : T1547.001 Registry Run Keys / Startup Folder (analyst-mapped)
// SOURCE    : https://www.malwarebytes.com/blog/threat-intel/2026/11/oxloader-abuses-dll-hijacking-to-distribute-different-malware-families
// AUTHOR    : krlplm
// =====================================================================
// Scope to monitored Windows registry value changes.
in(field=#event_simpleName, values=["AsepValueUpdate","RegGenericValueUpdate"])
| event_platform=Win
// Match the RunOnce location and the source-described staged executable.
| RegObjectName=/\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce$/i
| RegStringValue=/\\ProgramData\\[^\\]+\\[ ]*fl studio pro\.exe/i
// Preserve value and writer for investigation.
| table([@timestamp, aid, ComputerName, RegObjectName, RegValueName, RegStringValue, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Installers can create RunOnce values in ProgramData; examine the writer, file signature and adjacent DLLs.

## Validation

- Remove registry path and data filters to check event and field availability. Check syntax in Falcon over 1h and use `fieldset()` to confirm fields.

## Triage / next pivots

- Resolve the writer by aid and ContextProcessId; inspect process tree, adjacent UnityPlayer.dll and manifest.json, network activity and logons ±1h.

## Notes / limitations

- Registry telemetry depends on policy; a hit does not prove that the value ran. The random directory and value name are not assumed.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
