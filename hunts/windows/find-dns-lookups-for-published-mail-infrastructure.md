# Find DNS lookups for published mail infrastructure

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261113-snakekeylogger-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-13 |
| Report / topic | ASEC — SnakeKeylogger |
| Source | [Beware of phishing emails disguised as quote requests (SnakeKeylogger)](https://asec.ahnlab.com/en/96495/) · **CVE:** n/a |
| MITRE ATT&CK | T1071.003 Mail Protocols (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `DnsRequest` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If the reported SMTP infrastructure is resolved, we expect DNS requests for the mail hostname or recipient domain.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261113-snakekeylogger-02
// TITLE     : Find DNS lookups for published mail infrastructure
// HYPOTHESIS: the reported SMTP infrastructure is resolved, we expect DNS requests for the mail hostname or recipient domain.
// ATT&CK    : T1071.003 Mail Protocols
// SOURCE    : https://asec.ahnlab.com/en/96495/
// AUTHOR    : krlplm
// =====================================================================
#event_simpleName=DnsRequest event_platform=Win // Scope endpoint DNS telemetry.
| DomainName=/(^|\.)(hosting2\.ro\.hostsailor\.com|aewn\.buzz)\.?$/i // Refanged mail server and email domain, with subdomain coverage.
| table([@timestamp, aid, ComputerName, ContextProcessId, DomainName, RequestType], limit=1000) // Preserve stable analyst columns and bounded output.
```

## Tuning / false positives

- The mail server can host benign tenants. Correlate the requesting process and SMTP connections.

## Validation

- Run the event/platform scope alone over 1h with `| fieldset()`; confirm required fields and nonzero telemetry. Restore filters and check Falcon editor syntax, volume and any join truncation warnings. A zero result can reflect missing telemetry. No live tenant execution or positive test was performed locally.

## Triage / next pivots

- Link `aid` + `ContextProcessId` to process `aid` + `TargetProcessId`, or inspect the returned process and its parent via ParentProcessId. Pivot to DNS, network, file writes and logons on that aid ±1h; retain original artifacts for review.

## Notes / limitations

- The infected client may resolve only hosting2.ro.hostsailor.com, not the recipient domain aewn.buzz. Cached resolution may leave no DNS event. No email address is incorrectly treated as a DNS hostname.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
