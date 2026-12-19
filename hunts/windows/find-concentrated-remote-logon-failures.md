# Find concentrated remote logon failures

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261204-uat10147-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-04 |
| Report / topic | Cisco Talos — Reconstructing UAT-10147’s observed operational attack chain |
| Source | [Cisco Talos — Reconstructing UAT-10147’s observed operational attack chain](https://blog.talosintelligence.com/countering-ai-with-ai-reconstructing-uat-10147s-observed-operational-attack-chain/) (Cisco Talos, published 3 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1110.001 Password Guessing; T1110.003 Password Spraying (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: UserLogonFailed2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If the reported RDP password guessing reaches a monitored Windows host, multiple remote interactive or network logons from one address may fail in a short period.

## Query

```cql
// HUNT-ID: CTI-20261204-uat10147-04
// TITLE: Find concentrated remote logon failures
// HYPOTHESIS: If the reported RDP password guessing reaches a monitored Windows host, multiple remote interactive or network logons from one address may fail in a short period.
// ATT&CK: T1110.001 Password Guessing; T1110.003 Password Spraying (analyst-mapped)
// SOURCE: https://blog.talosintelligence.com/countering-ai-with-ai-reconstructing-uat-10147s-observed-operational-attack-chain/
// AUTHOR    : krlplm
#event_simpleName=UserLogonFailed2 event_platform=Win
// Types 10 and 3 represent remote interactive and network logon failures.
| in(field=LogonType, values=["10","3"])
| RemoteAddressIP4=*
| hour := @timestamp - (@timestamp % 3600000)
// Count attempts and accounts per host and source in each hour.
| groupBy([aid, ComputerName, RemoteAddressIP4, hour], function=[count(as=failures), count(UserName, distinct=true, as=users), collect([UserName, LogonType], limit=20, separator=" | ")], limit=max)
| test(failures >= 20)
| table([aid, ComputerName, RemoteAddressIP4, hour, failures, users, UserName, LogonType], limit=1000)
```

## Tuning / false positives

Threshold is a starting point; type 3 includes non-RDP traffic, and fixed buckets split bursts.

## Validation

Check event availability and parser mappings with `fieldset()`; remove the most restrictive predicate to confirm baseline telemetry.

## Triage / next pivots

Review matching raw events, actor or process lineage, and related authentication, file and network activity around the hit.

## Notes / limitations

A matching event is a lead, not proof of exploitation; collection, retention, process attribution and parser coverage vary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
