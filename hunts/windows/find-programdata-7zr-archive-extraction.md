# Find ProgramData 7zr archive extraction

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261127-softwareok-07` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-27 |
| Report / topic | ASEC — Software Supply Chain Attack via the Official SoftwareOK Website: Tampering with Q-Dir and DesktopOK Installation Files |
| Source | [Software Supply Chain Attack via the Official SoftwareOK Website: Tampering with Q-Dir and DesktopOK Installation Files](https://asec.ahnlab.com/en/96827/) (ASEC, 2026-11-26) · **CVE:** n/a |
| MITRE ATT&CK | T1140 Deobfuscate/Decode Files or Information, T1105 Ingress Tool Transfer (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If the installer unpacked its RAT package using the downloaded 7zr tool, process telemetry may show 7zr.exe running from ProgramData with an extraction command and a .7z archive argument.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261127-softwareok-07
// TITLE     : Find ProgramData 7zr archive extraction
// HYPOTHESIS: If the installer unpacked its RAT package using the downloaded 7zr tool, process telemetry may show 7zr.exe running from ProgramData with an extraction command and a .7z archive argument.
// ATT&CK    : T1140 Deobfuscate/Decode Files or Information, T1105 Ingress Tool Transfer
// SOURCE    : https://asec.ahnlab.com/en/96827/
// AUTHOR    : krlplm
// =====================================================================
// Scope to starts of the reported archive utility.
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^7zr\.exe$/i
// Match a ProgramData image OR the reported RAT package name (the source does not give 7zr.exe's drop path).
| case {
    ImageFileName=/\\ProgramData\\([^\\]{1,100}\\){0,10}7zr\.exe$/i | scope := "ProgramData 7zr";
    CommandLine=/dsv2_py39_agent\.7z/i | scope := "reported RAT package";
    *;
  }
| scope=*
| CommandLine=/(^|\s)[ex](\s|$)/i
| CommandLine=/\.7z(["\s]|$)/i
// Present utility and parent context.
| table([@timestamp, aid, ComputerName, UserName, scope, ParentBaseFileName, ImageFileName, CommandLine, SHA256HashData, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- 7zr is legitimate; deployment and backup workflows may extract archives from ProgramData.

## Validation

- Paste into Falcon over 1h and check syntax; remove the identifying filters to confirm event coverage. Remove command-line filters and test a benign archive extraction. These queries were not run against a Falcon tenant.

## Triage / next pivots

- Pivot on `aid` and process IDs to the process tree, DNS, connections and file writes; inspect host logons around the event (±1h).

## Notes / limitations

- The source reports extraction by 7zr but does not specify its execution path or command syntax; the reviewed query also matches any 7zr.exe extracting the reported dsv2_py39_agent.7z package regardless of path.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
