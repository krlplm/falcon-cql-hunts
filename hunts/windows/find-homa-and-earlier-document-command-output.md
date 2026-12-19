# Find Homa and earlier document command output

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261125-volant-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-25 |
| Report / topic | Check Point Research, Volant Manticore: Flying Under the Radar |
| Source | [Check Point Research, Volant Manticore: Flying Under the Radar](https://research.checkpoint.com/2026/volant-manticore-flying-under-the-radar/) · **CVE:** n/a |
| MITRE ATT&CK | T1059.003, T1059.001 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2, FileCreateInfo† |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

Homa redirects cmd.exe output to Users\Public\outputt2.txt; the earlier document backdoor uses ProgramData\UiAutomation.txt.

## Query

```cql
// HUNT-ID: CTI-20261125-volant-04
// TITLE: Find Homa and earlier document command output
// HYPOTHESIS: Homa redirects cmd.exe output to Users\Public\outputt2.txt; the earlier document backdoor uses ProgramData\UiAutomation.txt.
// ATT&CK: T1059.003, T1059.001 (analyst-mapped)
// SOURCE: https://research.checkpoint.com/2026/volant-manticore-flying-under-the-radar/
// AUTHOR    : krlplm
// VERIFY FIELD: FileCreateInfo† coverage for text files depends on sensor policy.
// [1] Match reported output files in process command lines or file writes.
in(field=#event_simpleName, values=["ProcessRollup2","FileCreateInfo"])
| event_platform=Win
| case { FileName=/^cmd\.exe$/i CommandLine=/\\Users\\Public\\outputt2\.txt/i | signal := "Homa output"; FileName=/^cmd\.exe$/i CommandLine=/\\ProgramData\\UiAutomation\.txt/i | signal := "document backdoor output"; TargetFileName=/\\(Users\\Public\\outputt2|ProgramData\\UiAutomation)\.txt$/i | signal := "output file"; *; }
| signal=*
// [2] Review execution and writer context.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, FileName, ParentBaseFileName, CommandLine, TargetFileName, TargetProcessId, ContextProcessId, signal], limit=1000)
```

## Tuning / false positives

- † FileCreateInfo and ordinary text file coverage require validation; redirected output may only appear in the cmd command line. These two backdoors are related reporting, not the same implant.

## Validation

- Run the event and platform scope without the behavioral or IOC filter and use `fieldset()` to confirm expected fields and telemetry before interpreting zero results.

## Triage / next pivots

- Pivot by `aid` and process IDs to the process tree, DNS, network and file activity, and review host logons within ±1 hour.

## Notes / limitations

- Telemetry depends on sensor platform, policy, retention and process visibility; corroborate hits with relevant application or network logs.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
