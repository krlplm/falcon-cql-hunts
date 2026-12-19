# Find Explorer-launched download utilities

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261119-uat12643-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-19 |
| Report / topic | Cisco Talos — UAT-12643 |
| Source | [Cisco Talos UAT-12643](https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/) · **CVE:** n/a |
| MITRE ATT&CK | T1204.002, T1105, T1218 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If a shortcut launches a signed downloader from Explorer, this telemetry may reveal it.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261119-uat12643-04
// TITLE     : Find Explorer-launched download utilities
// HYPOTHESIS: a shortcut launches a signed downloader from Explorer
// ATT&CK    : T1204.002, T1105, T1218
// SOURCE    : https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/
// AUTHOR    : krlplm
// =====================================================================
// Scope to Explorer children and the two reported utilities.
#event_simpleName=ProcessRollup2 event_platform=Win ParentBaseFileName=/^explorer\.exe$/i
| in(field=FileName, values=["MpCmdRun.exe","certutil.exe"], ignoreCase=true)
// Match the reported switches; the article prints a typographic dash before f.
| case { FileName=/^MpCmdRun\.exe$/i CommandLine=/-DownloadFile/i | rule := "defender-download"; FileName=/^certutil\.exe$/i CommandLine=/-urlcache/i CommandLine=/[–-]f(\s|$)/i | rule := "certutil-download"; *; }
| rule=*
// Preserve the launching context.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, TargetProcessId, rule], limit=1000)
```

## Tuning / false positives

- Administrators may launch download utilities interactively; Explorer parent does not prove LNK execution.

## Validation

- Test benign commands in a controlled environment and inspect process parentage.

## Triage / next pivots

- Review the event and host context; pivot on `aid` and Falcon process IDs to process tree, DNS, network and file activity, and logons ±1h when available.

## Notes / limitations

- Confirm event and field availability in the Event Data Dictionary; a missing event is not evidence of absence.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
