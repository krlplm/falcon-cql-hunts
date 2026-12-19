# Find KuboShell public MAC files

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261125-volant-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-25 |
| Report / topic | Check Point Research, Volant Manticore: Flying Under the Radar |
| Source | [Check Point Research, Volant Manticore: Flying Under the Radar](https://research.checkpoint.com/2026/volant-manticore-flying-under-the-radar/) · **CVE:** n/a |
| MITRE ATT&CK | T1071.001, T1059.001 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: FileCreateInfo†, NewScriptWritten |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

KuboShell registers through a MAC-named .log file and expects command output in a matching MAC-named re.txt file under Users\Public.

## Query

```cql
// HUNT-ID: CTI-20261125-volant-03
// TITLE: Find KuboShell public MAC files
// HYPOTHESIS: KuboShell registers through a MAC-named .log file and expects command output in a matching MAC-named re.txt file under Users\Public.
// ATT&CK: T1071.001, T1059.001 (analyst-mapped)
// SOURCE: https://research.checkpoint.com/2026/volant-manticore-flying-under-the-radar/
// AUTHOR    : krlplm
// VERIFY FIELD: FileCreateInfo† and TargetFileName coverage for ordinary text files varies by sensor and policy.
// [1] Look for the report's MAC-shaped public file names.
in(field=#event_simpleName, values=["FileCreateInfo","NewScriptWritten"])
| event_platform=Win
| TargetFileName=/\\Users\\Public\\([0-9a-f]{12}|[0-9a-f]{2}([:-][0-9a-f]{2}){5})(\.log|re\.txt)$/i
// [2] Keep the creating process for attribution.
| table([@timestamp, aid, ComputerName, TargetFileName, ContextProcessId, #event_simpleName], limit=1000)
```

## Tuning / false positives

- † VERIFY FIELD: FileCreateInfo is uncertain and ordinary .log/.txt writes may be absent. MAC formatting is an assumption; expand after inspecting actual files. Hidden PowerShell can be checked in the process tree.

## Validation

- Run the event and platform scope without the behavioral or IOC filter and use `fieldset()` to confirm expected fields and telemetry before interpreting zero results.

## Triage / next pivots

- Pivot by `aid` and process IDs to the process tree, DNS, network and file activity, and review host logons within ±1 hour.

## Notes / limitations

- Telemetry depends on sensor platform, policy, retention and process visibility; corroborate hits with relevant application or network logs.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
