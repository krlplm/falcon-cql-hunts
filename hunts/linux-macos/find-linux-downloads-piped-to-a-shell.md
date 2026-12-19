# Find Linux downloads piped to a shell

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261210-cairn-04` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-12-10 |
| Report / topic | Cairn, SNOWLIGHT and VSHELL |
| Source | [Zscaler — Cairn](https://www.zscaler.com/blogs/security-research/china-nexus-threat-actor-weaponizes-cairn-large-scale-ai-assisted-attack) (9 December 2026) |
| MITRE ATT&CK | T1059.004 Unix Shell, T1105 Ingress Tool Transfer (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

A Linux command invokes curl and pipes the downloaded script to a shell, consistent with the described SNOWLIGHT deployment.

## Query

```cql
// VERIFY FIELD: GrandParentBaseFileName in Event Data Dictionary (†).
// HUNT-ID: CTI-20261210-cairn-04
// TITLE: Find Linux downloads piped to a shell
// HYPOTHESIS: A Linux command invokes curl and pipes the downloaded script to a shell, consistent with the described SNOWLIGHT deployment.
// ATT&CK: T1059.004 Unix Shell, T1105 Ingress Tool Transfer (analyst-mapped)
// SOURCE: https://www.zscaler.com/blogs/security-research/china-nexus-threat-actor-weaponizes-cairn-large-scale-ai-assisted-attack
// AUTHOR    : krlplm
#event_simpleName=ProcessRollup2 event_platform=Lin
// Require a downloader and a pipe to a shell in the same recorded command line.
| CommandLine=/(^|[\/\s])curl([\s]|$)[^|\n]{0,2000}\|\s*(\/[^\s|]{1,200}\/)?(sh|bash|dash|zsh|ksh)(\s|$)/
// Format event time and enrich the tenant name for analyst review.
// LogScale caps raw searches and table() at 200 rows by default; keep the newest 10,000 matches.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, CommandLine, FileName, ImageFileName, ParentBaseFileName, GrandParentBaseFileName, SHA256HashData, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

- Install scripts commonly use this pattern; source reports curl execution but does not describe memfd, so no memfd claim is made.

## Validation

- Check event and field availability in the Event Data Dictionary; remove the most restrictive filter temporarily and confirm expected telemetry.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs to the process tree, related network, DNS and file activity, and nearby logons; compare with application or proxy logs.

## Notes / limitations

- Event collection depends on sensor, platform, policy and selected time range; joins can truncate and `table()` uses its default row cap.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
