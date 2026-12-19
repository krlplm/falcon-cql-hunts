# Find Word launching command interpreters

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261210-caspian-raven-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-10 |
| Report / topic | Caspian Raven |
| Source | [Check Point Research — Caspian Raven](https://research.checkpoint.com/2026/caspian-raven-targets-energy-and-defense-across-the-caucasus/) · [Check Point Blog — Caspian Raven](https://blog.checkpoint.com/security/caspian-raven-cyber-espionage-targets-central-asias-energy-and-defense-sectors/) (9 December 2026) |
| MITRE ATT&CK | T1566.001 Spearphishing Attachment, T1204.002 Malicious File, T1059.003 Windows Command Shell (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

The malicious Word template launches a command shell to execute the Plink tunnel.

## Query

```cql
// VERIFY FIELD: GrandParentBaseFileName in Event Data Dictionary (†).
// HUNT-ID: CTI-20261210-caspian-raven-04
// TITLE: Find Word launching command interpreters
// HYPOTHESIS: The malicious Word template launches a command shell to execute the Plink tunnel.
// ATT&CK: T1566.001 Spearphishing Attachment, T1204.002 Malicious File, T1059.003 Windows Command Shell (analyst-mapped)
// SOURCE: https://research.checkpoint.com/2026/caspian-raven-targets-energy-and-defense-across-the-caucasus/
// AUTHOR    : krlplm
#event_simpleName=ProcessRollup2 event_platform=Win
// Word spawning an interpreter is unusual and matches the observed chain.
| ParentBaseFileName=/^winword\.exe$/i
| FileName=/^(cmd|powershell|pwsh)\.exe$/i
// Format event time and enrich the tenant name for analyst review.
// LogScale caps raw searches and table() at 200 rows by default; keep the newest 10,000 matches.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, CommandLine, FileName, ImageFileName, ParentBaseFileName, GrandParentBaseFileName, SHA256HashData, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

- Office automation can legitimately spawn shells; hidden-window state is not established by this query.

## Validation

- Check event and field availability in the Event Data Dictionary; remove the most restrictive filter temporarily and confirm expected telemetry.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs to the process tree, related network, DNS and file activity, and nearby logons; compare with application or proxy logs.

## Notes / limitations

- Event collection depends on sensor, platform, policy and selected time range; joins can truncate and `table()` uses its default row cap.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
