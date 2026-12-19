# Find requests for the download domain

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261127-softwareok-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-27 |
| Report / topic | ASEC — Software Supply Chain Attack via the Official SoftwareOK Website: Tampering with Q-Dir and DesktopOK Installation Files |
| Source | [Software Supply Chain Attack via the Official SoftwareOK Website: Tampering with Q-Dir and DesktopOK Installation Files](https://asec.ahnlab.com/en/96827/) (ASEC, 2026-11-26) · **CVE:** n/a |
| MITRE ATT&CK | T1105 Ingress Tool Transfer (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: DnsRequest |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If the installer resolved its reported download infrastructure, DNS telemetry may show a request for c1a2.top or mail.c1a2.top.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261127-softwareok-02
// TITLE     : Find requests for the download domain
// HYPOTHESIS: If the installer resolved its reported download infrastructure, DNS telemetry may show a request for c1a2.top or mail.c1a2.top.
// ATT&CK    : T1105 Ingress Tool Transfer
// SOURCE    : https://asec.ahnlab.com/en/96827/
// AUTHOR    : krlplm
// =====================================================================
// Scope DNS events and match the reported domain and subdomains, including a root dot.
#event_simpleName=DnsRequest event_platform=Win
| DomainName=/(^|\.)c1a2\.top\.?$/i
// Present the process ID for attribution.
| table([@timestamp, aid, ComputerName, DomainName, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Investigation or security scanning may generate requests; review process context.

## Validation

- Paste into Falcon over 1h and check syntax; remove the identifying filters to confirm event coverage. Remove the domain filter and inspect DNS `fieldset()`. These queries were not run against a Falcon tenant.

## Triage / next pivots

- Pivot on `aid` and process IDs to the process tree, DNS, connections and file writes; inspect host logons around the event (±1h).

## Notes / limitations

- Caching or absent DNS telemetry can hide a download.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
