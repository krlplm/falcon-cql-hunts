# Find reported authentication infrastructure

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261204-entra-device-code-01` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-12-04 |
| Report / topic | Medium — Device Code Phishing to Entra ID Persistence |
| Source | [Medium — Device Code Phishing to Entra ID Persistence](https://medium.com/@espadar.julian/device-code-phishing-to-entra-id-persistence-how-threat-actors-turn-stolen-oauth-sessions-into-22ba6bfb7f81) · **CVE:** n/a |
| MITRE ATT&CK | T1528 Steal Application Access Token; T1078.004 Cloud Accounts |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: NG-SIEM · Data sources: Entra sign-in logs† |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If the reported device-code campaign used its scripted clients or datacenter infrastructure, Entra sign-in logs will show one of the five historical IPs or either reported python-requests user agent.

## Query

```cql
// HUNT-ID: CTI-20261204-entra-device-code-01
// TITLE: Find reported authentication infrastructure
// HYPOTHESIS: If the reported device-code campaign used its scripted clients or datacenter infrastructure, Entra sign-in logs will show one of the five historical IPs or either reported python-requests user agent.
// ATT&CK: T1528 Steal Application Access Token; T1078.004 Cloud Accounts
// SOURCE: https://medium.com/@espadar.julian/device-code-phishing-to-entra-id-persistence-how-threat-actors-turn-stolen-oauth-sessions-into-22ba6bfb7f81
// AUTHOR    : krlplm
// VERIFY FIELD: #repo, #Vendor and event.dataset are placeholders; replace with your Entra sign-in tags.
// VERIFY FIELD: source.ip†, user_agent.original†, user.name†, event.outcome† and app.display_name† depend on the parser.
#repo=<entra_repo> #Vendor=<entra_vendor> event.dataset=<entra_signin_dataset>
// Historical IPs and exact user-agent versions are report IOCs.
| (source.ip=/^(181\.214\.147\.42|92\.62\.251\.249|37\.252\.11\.196|146\.103\.38\.149|193\.109\.193\.166)$/ OR user_agent.original=/^python-requests\/2\.3(2\.5|4\.2)$/i)
// Preserve sign-in context for investigation.
| table([@timestamp, user.name, source.ip, user_agent.original, app.display_name, event.outcome], limit=1000)
```

## Tuning / false positives

Historical IPs can be reassigned; legitimate automation may use the same clients.

## Validation

Check event availability and parser mappings with `fieldset()`; remove the most restrictive predicate to confirm baseline telemetry.

## Triage / next pivots

Review matching raw events, actor or process lineage, and related authentication, file and network activity around the hit.

## Notes / limitations

A matching event is a lead, not proof of exploitation; collection, retention, process attribution and parser coverage vary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
