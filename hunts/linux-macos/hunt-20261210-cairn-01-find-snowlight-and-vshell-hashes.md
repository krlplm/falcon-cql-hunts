# Find SNOWLIGHT and VSHELL hashes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261210-cairn-01` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-12-10 |
| Report / topic | Cairn, SNOWLIGHT and VSHELL |
| Source | [Zscaler — Cairn](https://www.zscaler.com/blogs/security-research/china-nexus-threat-actor-weaponizes-cairn-large-scale-ai-assisted-attack) (9 December 2026) |
| MITRE ATT&CK | T1105 Ingress Tool Transfer (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Lin · Data sources: ProcessRollup2, NewExecutableWritten, PeFileWritten |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | high |

## Description

A Linux process or written executable has a reported SNOWLIGHT or VSHELL SHA-256.

## Query

```cql
// HUNT-ID: CTI-20261210-cairn-01
// TITLE: Find SNOWLIGHT and VSHELL hashes
// HYPOTHESIS: A Linux process or written executable has a reported SNOWLIGHT or VSHELL SHA-256.
// ATT&CK: T1105 Ingress Tool Transfer (analyst-mapped)
// SOURCE: https://www.zscaler.com/blogs/security-research/china-nexus-threat-actor-weaponizes-cairn-large-scale-ai-assisted-attack
// AUTHOR    : krlplm
#event_simpleName=/^(ProcessRollup2|NewExecutableWritten|PeFileWritten)$/ event_platform=Lin
// Exact report hashes are lowercase, as Falcon records them.
| in(field=SHA256HashData, values=["5cbd8c7c0e461950b4c5570f190abb92b957ed57b88a6ac7bbf2a2280f5b1a87","8d7ac70542daeb27de4dd74ab606ccae3365fe619fbec42924f6d7ba44f50363"])
// Format event time and enrich the tenant name for analyst review.
// LogScale caps raw searches and table() at 200 rows by default; keep the newest 10,000 matches.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, SHA256HashData, FileName, ImageFileName, CommandLine, TargetFileName, TargetProcessId, ContextProcessId], limit=10000)
```

## Tuning / false positives

- Hash collection differs by event and platform; scripts and variants can lack these hashes.

## Validation

- Check event and field availability in the Event Data Dictionary; remove the most restrictive filter temporarily and confirm expected telemetry.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs to the process tree, related network, DNS and file activity, and nearby logons; compare with application or proxy logs.

## Notes / limitations

- Event collection depends on sensor, platform, policy and selected time range; joins can truncate and `table()` uses its default row cap.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
