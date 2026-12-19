# Find curl delivery followed by staged HTA execution

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261031-asec-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-31 |
| Report / topic | ASEC — September 2026 Threat Trend Report on APT Attacks (South Korea) |
| Source | [September 2026 Threat Trend Report on APT Attacks (South Korea)](https://asec.ahnlab.com/en/96295/) (ASEC, September 2026 reporting period) · **CVE:** n/a |
| MITRE ATT&CK | T1105 Ingress Tool Transfer; T1218.005 Mshta (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 24h initially; widen to 7d after tuning |
| Query cost | high |
| Hit confidence | medium |

## Description

If Type B downloads and runs an HTA, curl download activity should precede mshta temporary-file execution on the same sensor within 15 minutes.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261031-asec-03
// TITLE     : Find curl delivery followed by staged HTA execution
// HYPOTHESIS: If Type B downloads and runs an HTA, curl download activity should precede mshta temporary-file execution on the same sensor within 15 minutes.
// ATT&CK    : T1105 Ingress Tool Transfer; T1218.005 Mshta (analyst-mapped)
// SOURCE    : https://asec.ahnlab.com/en/96295/
// AUTHOR    : krlplm
// =====================================================================
// Begin at the HTA execution endpoint of the chain.
#event_simpleName=ProcessRollup2 event_platform=Win
// Narrow to the reported proxy execution tool.
| FileName=/^mshta\.exe$/i
// Require a temporary HTA operand, a behavioral pattern rather than an IOC.
| CommandLine=/(\\Temp\\|%TEMP%).*\.hta(["\s]|$)/i
// Preserve execution time before joining delivery evidence.
| htaTime := @timestamp
// Same-host correlation allows delivery and execution to have different parents.
| join(query={
    #event_simpleName=ProcessRollup2 event_platform=Win
    // Restrict the subquery to the reported downloader.
    | FileName=/^curl\.exe$/i
    // Require HTTP delivery and HTA material.
    | CommandLine=/https?:\/\//i
    | CommandLine=/\.hta([?"\s]|$)/i
    // Alias evidence to preserve the mshta fields.
    | downloadTime := @timestamp
    | downloadCommand := CommandLine
    | downloadPID := TargetProcessId
  }, field=aid, key=aid, include=[downloadTime, downloadCommand, downloadPID], mode=inner)
// Enforce order and an analyst-selected 15-minute window.
| elapsedMs := htaTime - downloadTime
| test(elapsedMs >= 0)
| test(elapsedMs <= 900000)
// Expose both commands for manual output-path comparison.
| table([@timestamp, aid, ComputerName, UserName, TargetProcessId, ParentProcessId, CommandLine, downloadPID, downloadCommand, elapsedMs], limit=1000)
```

## Tuning / false positives

- Administrative HTAs may match. Confirm curl output path equals the executed HTA; tighten the time window if noisy.

## Validation

- Not run against Falcon. Parse over 1h in the console; remove detection filters to confirm scoped events exist, then use `fieldset()` to verify required fields. Confirm a known positive and inspect result/truncation warnings before widening.

## Triage / next pivots

- Pivot on aid plus Falcon process IDs: child ParentProcessId to parent TargetProcessId; event ContextProcessId to PR2 TargetProcessId. Review DNS/network, file writes and logons ±1h. For tasks, resolve the action to PR2 on the same aid. Confirm source-specific evidence in the notes below.

## Notes / limitations

- Same-host timing does not prove the same file. Opaque download URLs may be missed. Inspect the source-reported sys.dll write and subsequent modules. Join truncation can lose results; keep windows short.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
