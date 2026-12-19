# Find PowerShell reverse-shell or archive staging logic

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261105-gorbag-05` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-05 |
| Report / topic | Gorbag: Orcs at the border harvesting intelligence from Ukraine |
| Source | [Gorbag: Orcs at the border harvesting intelligence from Ukraine](https://www.welivesecurity.com/en/eset-research/gorbag-orcs-border-harvesting-intelligence-ukraine/) (ESET, 2026-11-03) · **CVE:** n/a |
| MITRE ATT&CK | T1059.001 PowerShell (analyst-mapped subtechnique); T1560 Archive Collected Data |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If Gorbag-style PowerShell scripting is visible, command lines may expose reverse-shell primitives or archive creation.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261105-gorbag-05
// TITLE     : Find PowerShell reverse-shell or archive staging logic
// HYPOTHESIS: If Gorbag-style PowerShell scripting is visible, command lines may expose reverse-shell primitives or archive creation.
// ATT&CK    : T1059.001 PowerShell (analyst-mapped subtechnique); T1560 Archive Collected Data
// SOURCE    : https://www.welivesecurity.com/en/eset-research/gorbag-orcs-border-harvesting-intelligence-ukraine/
// AUTHOR    : krlplm
// =====================================================================
// Scope PowerShell execution; this is a behavioral triage query, not a Prime signature.
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(powershell|powershell_ise|pwsh)\.exe$/i // Restrict costly command parsing.
| case {
    CommandLine=/(TCPClient|Net\.Sockets|GetStream)/i CommandLine=/(Invoke-Expression|\biex\b|Read\(|ReadAsync)/i | behavior := "reverse-shell primitives";
    CommandLine=/(Compress-Archive|IO\.Compression\.ZipFile|CreateFromDirectory)/i | behavior := "archive staging";
    *;
  } // Generic implementation alternatives for the report's scripting behaviors.
| behavior=* // Keep only the scripting indicators.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, TargetProcessId, behavior], limit=1000) // Review intent in process context.
```

## Tuning / false positives

- Backup scripts create archives; administrators and diagnostic scripts use sockets. Prioritize unexpected parents and user-writable images.

## Validation

- Not tenant-tested. Run the event/platform scope alone over 1h, then `fieldset()` to verify fields; restore filters incrementally. Check editor errors and truncation warnings. Confirm a known positive in an authorized lab or retained telemetry.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs: execution `TargetProcessId`, child `ParentProcessId`, and file/DNS/network `ContextProcessId`. Review the process tree, file writes, network destinations and logons ±1h.

## Notes / limitations

- Exact API fragments are generic behavioral heuristics, not literals recovered from the article. PS2EXE can execute PowerShell inside a .NET binary without powershell.exe; use the IOC sweep and network pivots for that blind spot. Encoded/script-file commands may hide these strings.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
