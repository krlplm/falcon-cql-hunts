# Find WalletLink domain lookups

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261211-chrome-ext-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-11 |
| Report / topic | WalletLink Chrome extension |
| Source | [Malwarebytes WalletLink](https://www.malwarebytes.com/blog/threat-intel/2026/12/malicious-chrome-extension-secretly-redirects-your-bank-transfer-to-attackers) (2026-12) |
| MITRE ATT&CK | T1071.001, T1176 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `DnsRequest` · **Recommended window:** 30d · **Cost:** medium · **Hit confidence:** medium |
| Recommended window | 30d |
| Query cost | medium · **Hit confidence:** medium |

## Description

If WalletLink infrastructure is contacted, DNS telemetry may record one of the four published domains.

## Query

```cql
// HUNT-ID: CTI-20261211-chrome-ext-01
// TITLE: Find WalletLink domain lookups
// HYPOTHESIS: If WalletLink infrastructure is contacted, DNS telemetry may record one of the four published domains.
// ATT&CK: T1071.001, T1176 (analyst-mapped)
// SOURCE: https://www.malwarebytes.com/blog/threat-intel/2026/12/malicious-chrome-extension-secretly-redirects-your-bank-transfer-to-attackers
// AUTHOR    : krlplm
// Scope to relevant Falcon event types and platform.
#event_simpleName=DnsRequest event_platform=Win
// Re-fanged vendor domains; match exact names and subdomains.
| DomainName=/(^|[.])(sport9green2026[.]com|cnd-lin-2026[.]com|i5m[.]org|cdn2[.]info)$/i
// DomainName is the queried domain on DNS events; preserve it explicitly.
// VERIFY FIELD: IP4Records† in Event Data Dictionary.
| QueriedDomain := DomainName
// Retain the newest matching events for analyst review.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, QueriedDomain, IP4Records, ContextProcessId], limit=10000)
```

## Tuning / false positives

Domain hits can be unrelated or shared; validate process and DNS context.

## Validation

In Falcon, test a short window, remove the indicator filters as a telemetry control, and use `fieldset()` to verify fields; validate with a known safe test event when available.

## Triage / next pivots

Review the process tree by `aid` and process IDs, related DNS, network and file events, and host logons around the hit.

## Notes / limitations

Domain hits can be unrelated or shared; validate process and DNS context.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
