# Find DNS requests for the reported XLoader C2

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261114-asec-xloader-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-14 |
| Report / topic | ASEC — Purchase-order phishing delivering XLoader |
| Source | [Beware of phishing emails disguised as purchase order confirmation requests (Xloader)](https://asec.ahnlab.com/en/96513/) (publication date not stated) · **CVE:** n/a |
| MITRE ATT&CK | T1071.001 Application Layer Protocol: Web Protocols (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=DnsRequest` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If XLoader resolves its reported C2 hostname, we expect matching DNS requests.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261114-asec-xloader-02
// TITLE     : Find DNS requests for the reported XLoader C2
// HYPOTHESIS: If XLoader resolves its reported C2 hostname, we expect matching DNS requests.
// ATT&CK    : T1071.001 Application Layer Protocol: Web Protocols (analyst-mapped)
// SOURCE    : https://asec.ahnlab.com/en/96513/
// AUTHOR    : krlplm
// =====================================================================
// Scope endpoint DNS before matching the reported hostname.
#event_simpleName=DnsRequest event_platform=Win
// Match only the reported host, permitting a terminal DNS dot.
| DomainName=/^www\.dumbsplash\.com\.?$/i
// Preserve process linkage for attribution.
| table([@timestamp, aid, ComputerName, ContextProcessId, DomainName, RequestType], limit=1000)
```

## Tuning / false positives

- Security scanning, sandboxes and browser visits may resolve the host. Correlate with loader execution.

## Validation

- Test syntax in Falcon over 1h. Remove the match/behavior stages, retain event/platform scope, and run `fieldset()` to confirm every referenced field and telemetry availability. Verify a known historical positive or an authorized lab reproduction, then review volume and truncation warnings. These checks have not been run here.

## Triage / next pivots

- Resolve process ancestry on aid + TargetProcessId; link ContextProcessId to TargetProcessId on the same aid. Review DNS, connections, file writes and logons ±1h, then confirm user and authorization.

## Notes / limitations

- Proxy/WAF-only URL IOC: http://www.dumbsplash.com/ilto/ (path /ilto/). Falcon endpoint telemetry has no HTTP URL-path or User-Agent visibility. DNS caching or alternate resolution can hide requests.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
