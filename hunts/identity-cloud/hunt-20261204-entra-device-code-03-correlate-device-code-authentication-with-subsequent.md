# Correlate device-code authentication with subsequent activity

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261204-entra-device-code-03` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-12-04 |
| Report / topic | Medium — Device Code Phishing to Entra ID Persistence |
| Source | [Medium — Device Code Phishing to Entra ID Persistence](https://medium.com/@espadar.julian/device-code-phishing-to-entra-id-persistence-how-threat-actors-turn-stolen-oauth-sessions-into-22ba6bfb7f81) · **CVE:** n/a |
| MITRE ATT&CK | T1566 Phishing; T1528 Steal Application Access Token; T1098.005 Device Registration (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: NG-SIEM · Data sources: Entra sign-in and audit logs† |
| Recommended window | 7d |
| Query cost | high |
| Hit confidence | low |

## Description

If a stolen device-code session is redeemed or used to register a device, the same identity will show device-code or broker activity followed within four hours by non-interactive sign-in or device registration.

## Query

```cql
// HUNT-ID: CTI-20261204-entra-device-code-03
// TITLE: Correlate device-code authentication with subsequent activity
// HYPOTHESIS: If a stolen device-code session is redeemed or used to register a device, the same identity will show device-code or broker activity followed within four hours by non-interactive sign-in or device registration.
// ATT&CK: T1566 Phishing; T1528 Steal Application Access Token; T1098.005 Device Registration (analyst-mapped)
// SOURCE: https://medium.com/@espadar.julian/device-code-phishing-to-entra-id-persistence-how-threat-actors-turn-stolen-oauth-sessions-into-22ba6bfb7f81
// AUTHOR    : krlplm
// VERIFY FIELD: #repo, #Vendor, event.dataset, user.name†, source.ip†, authentication.protocol†, app.display_name†, error.code†, sign_in.type† and event.action† are placeholders; normalize the same user across both datasets.
#repo=<entra_repo> #Vendor=<entra_vendor>
| (event.dataset=<entra_signin_dataset> OR event.dataset=<entra_audit_dataset>)
| user.name=*
// Tag each side; device-code protocol, Authentication Broker or AADSTS50199 (seen on the initial interactive attempts) mark the initial phase.
| case {
    (authentication.protocol=/^deviceCode$/i OR app.display_name=/^Microsoft Authentication Broker$/i OR error.code=/^(AADSTS)?50199$/i) | phase := "initial" | initialTime := @timestamp | initialIP := source.ip;
    sign_in.type=/^non.?interactive$/i | phase := "followup" | followTime := @timestamp | followIP := source.ip;
    event.action=/^(Add device|Register device|Add registered owner to device|Add registered users to device)\s*$/i | phase := "followup" | followTime := @timestamp;
    *;
  }
| phase=*
// Four-hour fixed buckets are candidates, not a strict pairwise sequence.
| window := @timestamp - (@timestamp % 14400000)
| groupBy([user.name, window], function=[count(phase, distinct=true, as=phases), count(source.ip, distinct=true, as=ips), min(initialTime, as=initialTime), max(followTime, as=followTime), collect([initialIP, followIP, event.action, error.code], limit=20, separator=" | ")], limit=max)
| test(phases >= 2)
// Review fix: the source says tokens were redeemed from a different IP/location, so require 2+ source IPs in the window.
| test(ips >= 2)
| test(followTime >= initialTime)
| table([user.name, window, phases, ips, initialTime, followTime, initialIP, followIP, event.action, error.code], limit=1000)
```

## Tuning / false positives

Review individual events to confirm distinct IPs for non-interactive redemption and the actual ordering; fixed buckets miss sequences crossing boundaries and aggregates can mix events.

## Validation

Check event availability and parser mappings with `fieldset()`; remove the most restrictive predicate to confirm baseline telemetry.

## Triage / next pivots

Review matching raw events, actor or process lineage, and related authentication, file and network activity around the hit.

## Notes / limitations

A matching event is a lead, not proof of exploitation; collection, retention, process attribution and parser coverage vary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
