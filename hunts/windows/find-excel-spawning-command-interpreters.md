# Find Excel spawning command interpreters

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261105-gorbag-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-05 |
| Report / topic | Gorbag: Orcs at the border harvesting intelligence from Ukraine |
| Source | [Gorbag: Orcs at the border harvesting intelligence from Ukraine](https://www.welivesecurity.com/en/eset-research/gorbag-orcs-border-harvesting-intelligence-ukraine/) (ESET, 2026-11-03) · **CVE:** n/a |
| MITRE ATT&CK | T1204.002 User Execution: Malicious File; T1059.001 PowerShell (analyst-mapped subtechnique) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If an Excel lure triggers shell execution, EXCEL.EXE will parent PowerShell or cmd.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261105-gorbag-04
// TITLE     : Find Excel spawning command interpreters
// HYPOTHESIS: If an Excel lure triggers shell execution, EXCEL.EXE will parent PowerShell or cmd.
// ATT&CK    : T1204.002 User Execution: Malicious File; T1059.001 PowerShell (analyst-mapped subtechnique)
// SOURCE    : https://www.welivesecurity.com/en/eset-research/gorbag-orcs-border-harvesting-intelligence-ukraine/
// AUTHOR    : krlplm
// =====================================================================
// Scope process starts to the reported lure application.
#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^excel\.exe$/i // Restrict the Office-child template to Excel.
| FileName=/^(powershell|pwsh|cmd)\.exe$/i // Behavioral interpreters, not sample names.
| table([@timestamp, aid, ComputerName, UserName, ParentProcessId, TargetProcessId, ParentBaseFileName, FileName, CommandLine, SHA256HashData], limit=1000) // Preserve the parent-child evidence.
```

## Tuning / false positives

- Legitimate spreadsheet automation can launch shells; inspect workbook provenance and parent command line.

## Validation

- Not tenant-tested. Run the event/platform scope alone over 1h, then `fieldset()` to verify fields; restore filters incrementally. Check editor errors and truncation warnings. Confirm a known positive in an authorized lab or retained telemetry.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs: execution `TargetProcessId`, child `ParentProcessId`, and file/DNS/network `ContextProcessId`. Review the process tree, file writes, network destinations and logons ±1h.

## Notes / limitations

- Shell spawning is an analyst-derived macro-lure heuristic; the article directly describes VBA dropping and executing BeautyStealer, which may bypass shells. Also review Excel children from ProgramData.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
