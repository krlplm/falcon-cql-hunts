# Find executables launched with a PSH extension

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261203-hts-backdoors-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-03 |
| Report / topic | ASEC — What Are the Two Backdoors Hidden in the Stock Trading Program? |
| Source | [What Are the Two Backdoors Hidden in the Stock Trading Program?](https://asec.ahnlab.com/en/96898/) (ASEC, date not specified in source text) · **CVE:** n/a |
| MITRE ATT&CK | T1195.002, T1036.005 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

The HTS update chain may execute IHCPatch.psh or ValueUpPatch.psh as an image despite the script-like extension.

## Query

```cql
// HUNT-ID: CTI-20261203-hts-backdoors-03
// TITLE: Find executables launched with a PSH extension
// HYPOTHESIS: The HTS update chain may execute IHCPatch.psh or ValueUpPatch.psh as an image despite the script-like extension.
// ATT&CK: T1195.002, T1036.005 (analyst-mapped)
// SOURCE: https://asec.ahnlab.com/en/96898/
// AUTHOR    : krlplm
// Scope Windows process starts.
#event_simpleName=ProcessRollup2 event_platform=Win
// Executed .psh images are unusual; the source describes executable patch files.
| ImageFileName=/\.psh$/i
// Preserve parent and image for validation.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, SHA256HashData, TargetProcessId], limit=1000)
```

## Tuning / false positives

Review legitimate software that uses executable .psh files and inspect signer and updater parent.

## Validation

Use an inert lab executable renamed to a .psh extension where policy permits.

## Triage / next pivots

Inspect the process tree on aid and TargetProcessId; pivot to DNS, network and file events by ContextProcessId, and review host logons ±1h.

## Notes / limitations

Execution through another loader may not produce a .psh image path.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
