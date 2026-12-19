# Find Word startup template writes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261210-caspian-raven-05` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-10 |
| Report / topic | Caspian Raven |
| Source | [Check Point Research — Caspian Raven](https://research.checkpoint.com/2026/caspian-raven-targets-energy-and-defense-across-the-caucasus/) · [Check Point Blog — Caspian Raven](https://blog.checkpoint.com/security/caspian-raven-cyber-espionage-targets-central-asias-energy-and-defense-sectors/) (9 December 2026) |
| MITRE ATT&CK | T1137.001 Office Template Macros (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: *FileWritten (Office/OOXML)†, FileCreateInfo† |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

A file (the macro document saved as a template) is written into the Word STARTUP folder, so Word loads it on every launch.

## Query

```cql
// HUNT-ID: CTI-20261210-caspian-raven-05
// TITLE: Find Word startup template writes
// HYPOTHESIS: A file (the macro document saved as a template) is written into the Word STARTUP folder, so Word loads it on every launch.
// ATT&CK: T1137.001 Office Template Macros (analyst-mapped)
// SOURCE: https://research.checkpoint.com/2026/caspian-raven-targets-energy-and-defense-across-the-caucasus/
// AUTHOR    : krlplm
// VERIFY FIELD: FileCreateInfo and the Office *FileWritten events in Event Data Dictionary (†); collection is policy-dependent.
#event_simpleName=/^([A-Za-z]{1,40}FileWritten|FileCreateInfo)$/ event_platform=Win
// Scope to %APPDATA%\Microsoft\Word\STARTUP (any template extension: .dot, .dotm, .dotx or renamed).
| TargetFileName=/\\microsoft\\word\\startup\\[^\\]{1,200}$/i
// No process join: writes here are rare; pivot from ContextProcessId to the writer (WINWORD.EXE per source).
// LogScale caps raw searches and table() at 200 rows by default; keep the newest 10,000 matches.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, TargetFileName, FileName, SHA256HashData, ContextProcessId], limit=10000)
```

## Tuning / false positives

- † FileCreateInfo / Office write coverage varies; redirected startup folders are not covered. Confirm the writer is WINWORD.EXE via ContextProcessId.

## Validation

- Check event and field availability in the Event Data Dictionary; remove the most restrictive filter temporarily and confirm expected telemetry.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs to the process tree, related network, DNS and file activity, and nearby logons; compare with application or proxy logs.

## Notes / limitations

- Event collection depends on sensor, platform, policy and selected time range; joins can truncate and `table()` uses its default row cap.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
