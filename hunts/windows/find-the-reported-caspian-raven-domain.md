# Find the reported Caspian Raven domain

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261210-caspian-raven-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-10 |
| Report / topic | Caspian Raven |
| Source | [Check Point Research — Caspian Raven](https://research.checkpoint.com/2026/caspian-raven-targets-energy-and-defense-across-the-caucasus/) · [Check Point Blog — Caspian Raven](https://blog.checkpoint.com/security/caspian-raven-cyber-espionage-targets-central-asias-energy-and-defense-sectors/) (9 December 2026) |
| MITRE ATT&CK | T1071.004 DNS (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: DnsRequest |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

A process resolves the regiontoday.com command-and-control domain contacted by the Word macro.

## Query

```cql
// HUNT-ID: CTI-20261210-caspian-raven-02
// TITLE: Find the reported Caspian Raven domain
// HYPOTHESIS: A process resolves the regiontoday.com command-and-control domain contacted by the Word macro.
// ATT&CK: T1071.004 DNS (analyst-mapped)
// SOURCE: https://research.checkpoint.com/2026/caspian-raven-targets-energy-and-defense-across-the-caucasus/
// AUTHOR    : krlplm
// VERIFY FIELD: IP4Records in Event Data Dictionary (†).
// Re-fanged the reported domain.
#event_simpleName=DnsRequest event_platform=Win
| DomainName=/(^|\.)regiontoday\.com\.?$/i
// DomainName on this event is the DNS question; preserve it explicitly.
| QueriedDomain := DomainName
// Format event time and enrich the tenant name for analyst review.
// LogScale caps raw searches and table() at 200 rows by default; keep the newest 10,000 matches.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, QueriedDomain, IP4Records, RequestType, ContextProcessId], limit=10000)
```

## Tuning / false positives

- † IP4Records may be unavailable. The mandatory DomainName column is the DNS question.

## Validation

- Check event and field availability in the Event Data Dictionary; remove the most restrictive filter temporarily and confirm expected telemetry.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs to the process tree, related network, DNS and file activity, and nearby logons; compare with application or proxy logs.

## Notes / limitations

- Event collection depends on sensor, platform, policy and selected time range; joins can truncate and `table()` uses its default row cap.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
