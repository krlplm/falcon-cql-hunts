# Find callback-domain DNS requests

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261104-inno-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-04 |
| Report / topic | Microsoft — Fake downloads and monetization |
| Source | [Microsoft — Fake-download campaign uses trojanized installers to deliver monetization payloads](https://www.microsoft.com/en-us/security/blog/2026/11/03/fake-download-campaign-uses-trojanized-installers-deliver-monetization-payloads/) · **CVE:** n/a |
| MITRE ATT&CK | T1071.001 Application Layer Protocol: Web Protocols |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: Falcon event types shown in the first query filter; file telemetry depends on sensor/policy. |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium; validate with correlated evidence. |

## Description

If the bundle resolved its callback infrastructure, DNS should contain one of the source domains or subdomains.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261104-inno-02
// TITLE     : Find callback-domain DNS requests
// HYPOTHESIS: the bundle resolved its callback infrastructure, DNS should contain one of the source domains or subdomains.
// ATT&CK    : T1071.001 Application Layer Protocol: Web Protocols
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/11/03/fake-download-campaign-uses-trojanized-installers-deliver-monetization-payloads/
// AUTHOR    : krlplm
// =====================================================================
// No hostname-presence requirement on DNS telemetry.
#event_simpleName=DnsRequest
// Union of the IOC table and all 15 domains in Microsoft's hunting query; refanged.
| DomainName=/(^|\.)(orbittrack\.cfd|prairielink\.cfd|willowbox\.xyz|stonestation\.cfd|foldlodge\.xyz|friendsanchor\.xyz|fallport\.cfd|wishcourt\.cfd|cratebase\.cfd|belieftrack\.cfd|beliefdesk\.xyz|companyharbor\.xyz|signalpane\.cfd|inkact\.xyz|wishgrove\.cfd)\.?$/i
// Preserve host identity and pivot fields; missing display fields do not filter rows.
| table([@timestamp, aid, ComputerName, DomainName, RequestType, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Domain-only matches are leads; check process and historical infrastructure ownership.

## Validation

- Not run in Falcon. Retain only event/platform filters as a 1h telemetry control; use `fieldset()` to confirm fields. Restore filters, check editor syntax and known positive examples, then review volume and truncation warnings.

## Triage / next pivots

- Resolve process ancestry on `aid` + `TargetProcessId`/`ParentProcessId`; attribute DNS, network and writes on `aid` + `ContextProcessId`. Review logons ±1h and correlate source-specific web or installation evidence.

## Notes / limitations

- DNS does not establish the HTTP offer callback or a successful installation.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
