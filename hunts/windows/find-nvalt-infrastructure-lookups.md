# Find Nvalt infrastructure lookups

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261211-purehvnc-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-11 |
| Report / topic | Nvalt and PureHVNC |
| Source | [Fortinet Nvalt and PureHVNC](https://www.fortinet.com/blog/threat-research/malicious-customer-complaints-deliver-a-new-rmm-tool-and-purehvnc-rat) (2026-12) |
| MITRE ATT&CK | T1071.001, T1105 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `DnsRequest` · **Recommended window:** 30d · **Cost:** medium · **Hit confidence:** medium |
| Recommended window | 30d |
| Query cost | medium · **Hit confidence:** medium |

## Description

If the Nvalt chain resolves its reported delivery or management infrastructure, DNS events may contain a listed domain.

## Query

```cql
// HUNT-ID: CTI-20261211-purehvnc-01
// TITLE: Find Nvalt infrastructure lookups
// HYPOTHESIS: If the Nvalt chain resolves its reported delivery or management infrastructure, DNS events may contain a listed domain.
// ATT&CK: T1071.001, T1105 (analyst-mapped)
// SOURCE: https://www.fortinet.com/blog/threat-research/malicious-customer-complaints-deliver-a-new-rmm-tool-and-purehvnc-rat
// AUTHOR    : krlplm
// Scope to relevant Falcon event types and platform.
#event_simpleName=DnsRequest event_platform=Win
// Re-fanged source domains; suffix matching also includes subdomains.
| DomainName=/(^|[.])(viewinvoicepdf[.]com|mailgoogle[.]app|mailgoogle[.]net|michaelstudiolab[.]com|travelbuildmarketing[.]com|xmetaads-viewinvoicepdfcom[.]vercel[.]app|drivewindows[.]com|xmetavn[.]b-cdn[.]net|nvalt-manager[.]com)$/i
// Preserve the queried domain; DNS DomainName is not a user domain.
// VERIFY FIELD: IP4Records† in Event Data Dictionary.
| QueriedDomain := DomainName
// Retain the newest matching events for analyst review.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, QueriedDomain, IP4Records, ContextProcessId], limit=10000)
```

## Tuning / false positives

DNS matches alone do not establish infection.

## Validation

In Falcon, test a short window, remove the indicator filters as a telemetry control, and use `fieldset()` to verify fields; validate with a known safe test event when available.

## Triage / next pivots

Review the process tree by `aid` and process IDs, related DNS, network and file events, and host logons around the hit.

## Notes / limitations

DNS matches alone do not establish infection.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
