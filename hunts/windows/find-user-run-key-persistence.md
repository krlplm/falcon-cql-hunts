# Find user Run key persistence

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261119-uat12643-06` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-19 |
| Report / topic | Cisco Talos — UAT-12643 |
| Source | [Cisco Talos UAT-12643](https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/) · **CVE:** n/a |
| MITRE ATT&CK | T1547.001 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: AsepValueUpdate, RegGenericValueUpdate |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If a user Run value points to a payload in a user-writable location, this telemetry may reveal it.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261119-uat12643-06
// TITLE     : Find user Run key persistence
// HYPOTHESIS: a user Run value points to a payload in a user-writable location
// ATT&CK    : T1547.001
// SOURCE    : https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/
// AUTHOR    : krlplm
// =====================================================================
// Scope to monitored autorun registry updates.
in(field=#event_simpleName, values=["AsepValueUpdate","RegGenericValueUpdate"])
| event_platform=Win
// User hive paths can appear as USER SID or HKCU; validate the local representation.
| RegObjectName=/\\(USER\\[^\\]+|HKCU)\\Software\\Microsoft\\Windows\\CurrentVersion\\Run$/i
| RegStringValue=/\\Users\\[^\\]+\\(AppData|Downloads|Desktop)\\/i
// Preserve the name for analyst review of apparent randomization.
| table([@timestamp, aid, ComputerName, RegObjectName, RegValueName, RegStringValue, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Many user applications register autoruns; randomness is assessed by the analyst, not inferred by the query.

## Validation

- Inspect actual user-hive path representation and test an authorized Run value.

## Triage / next pivots

- Review the event and host context; pivot on `aid` and Falcon process IDs to process tree, DNS, network and file activity, and logons ±1h when available.

## Notes / limitations

- Registry telemetry depends on sensor policy; HKCU representation varies.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
