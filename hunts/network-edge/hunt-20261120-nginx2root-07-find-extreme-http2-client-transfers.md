# Find extreme HTTP2 client transfers

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261120-nginx2root-07` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-20 |
| Source | [NGINX2Root (CVE-2026-123007): Frequently asked questions about five critical NGINX vulnerabilities](https://www.tenable.com/blog/nginx2root-cve-2026-123007-frequently-asked-questions-about-five-critical-nginx) (Tenable, 2026-11-19 update) · **CVE:** CVE-2026-123007 |
| MITRE ATT&CK | T1190 Exploit Public-Facing Application, T1499 Endpoint Denial of Service (analyst-mapped) |
| CVE | CVE-2026-123007 |
| Type | Behavioral |
| Platform / data source | Platform: NG-SIEM WAF / LB / reverse proxy · Data sources: Third-party connection logs; parser fields† |
| Recommended window | 7d |
| Query cost | high |
| Hit confidence | low |

## Description

If the public PoC sends its required large HTTP/2 stream, proxy logs may show extreme bytes and a long connection.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261120-nginx2root-07
// TITLE     : Find extreme HTTP2 client transfers
// HYPOTHESIS: If the public PoC sends its required large HTTP/2 stream, proxy logs may show extreme bytes and a long connection.
// ATT&CK    : T1190 Exploit Public-Facing Application, T1499 Endpoint Denial of Service
// SOURCE    : https://www.tenable.com/blog/nginx2root-cve-2026-123007-frequently-asked-questions-about-five-critical-nginx
// AUTHOR    : krlplm
// =====================================================================
// Replace placeholder repository and vendor with actual indexed tags before running.
#repo="YOUR_PROXY_REPO" #Vendor="YOUR_PROXY_VENDOR"
// VERIFY FIELD: network.protocol†, source.ip†, connection.id†, network.bytes†, event.duration†; confirm parser and units.
// Keep HTTP/2 records with the client and connection identifiers needed for grouping.
| network.protocol=/^(http\/2|http2|h2|2)$/i
| source.ip=* connection.id=* network.bytes=* event.duration=*
// Sum per-connection incremental bytes; use maximum observed duration in nanoseconds.
| groupBy([source.ip, connection.id], function=[sum(network.bytes, as=bytesTotal), max(event.duration, as=durationNs), count(as=records)], limit=max)
// Approximate 128 GB decimal and 50 minutes; tune to local logging and clock limits.
| bytesTotal>=128000000000
| durationNs>=3000000000000
// Retain client and connection context for investigation.
| table([source.ip, connection.id, bytesTotal, durationNs, records], limit=1000)
```

## Tuning / false positives

- Large legitimate transfers and shared clients can match; tune volume, duration and known bulk workloads.

## Validation

- Replace tags and verify fieldset, units, event granularity and HTTP/2 values; replay representative known connection records. Paste into the Falcon editor over 1h; check syntax and use `fieldset()` on the scoped events.

## Triage / next pivots

- Pivot from client and connection ID to WAF requests, target virtual host, upstream and corresponding endpoint process events.

## Notes / limitations

- All third-party fields are parser-dependent†. Sum only incremental bytes: cumulative counters overcount, request logs may not expose connection IDs, and sampled logs undercount. The PoC needs roughly 128 GB and a connection near the one-hour limit; HTTP/2 termination upstream may prevent this signal. T1499 is an impact hypothesis, not a claim of observed DoS.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
