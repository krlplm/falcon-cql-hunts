# Find reported C2 and other domain resolutions

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261118-unit42-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-18 |
| Report / topic | Unit 42 — KUKURAT and PerfectPioneer |
| Source | [QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/) (Unit42, 2026-11) · **CVE:** n/a |
| MITRE ATT&CK | T1071.001 Web Protocols (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `DnsRequest` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If a monitored process resolves a reported domain, DNS telemetry may record the host or a subdomain.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261118-unit42-02
// TITLE     : Find reported C2 and other domain resolutions
// HYPOTHESIS: If a monitored process resolves a reported domain, DNS telemetry may record the host or a subdomain.
// ATT&CK    : T1071.001 Web Protocols
// SOURCE    : https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/
// AUTHOR    : krlplm
// =====================================================================
// Scope endpoint DNS.
#event_simpleName=DnsRequest
// Exact listed hosts and registrable domains plus subdomains, refanged; it.com is a shared suffix so retain the reported third-level domains.
| DomainName=/(^|\.)(maui-cocktailbar\.com|ads-edge\.com|wkuyda\.com|thailisting\.net|yangon\.it\.com|cloudflacecdn\.com|police\.gr\.com|investigationj6\.com|sacofficegov\.com)\.?$/i
// Preserve endpoint and process identifiers.
| table([@timestamp, aid, ComputerName, DomainName, ContextProcessId], limit=5000)
```

## Tuning / false positives

- Validate passive DNS and process context; domain reuse and DNS-only hits do not prove communication.

## Validation

- Check syntax in the tenant over a short window; remove the behavior or IOC filter and use `fieldset()` to verify source events and fields. Test representative positive events where authorized.

## Triage / next pivots

- Pivot on `aid` and the process IDs to the parent/child tree, DNS, network, file writes and host logons ±1 hour where applicable; investigate identity or message context for third-party logs.

## Notes / limitations

- DNS caching and external resolvers reduce coverage; search historical data in chunks.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
