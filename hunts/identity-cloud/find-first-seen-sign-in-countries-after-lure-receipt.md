# Find first-seen sign-in countries after lure receipt

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261116-m365-outage-05` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-11-16 |
| Report / topic | Medium / MAG212 CYBER — Microsoft 365 Outage Phishing: EX1550543 Lures and KQL Hunts |
| Source | [Microsoft 365 Outage Phishing: EX1550543 Lures and KQL Hunts](https://medium.com/@letvoip_13679/microsoft-365-outage-phishing-ex1550543-lures-and-kql-hunts-f4cca082cc14) (Medium / MAG212 CYBER, 2026-11-15) · **CVE:** n/a |
| MITRE ATT&CK | T1078.004 Cloud Accounts (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Cloud · Data sources: NG-SIEM Entra ID sign-ins plus email telemetry |
| Recommended window | 30-day sign-in baseline through present; recipient table 30 days |
| Query cost | high |
| Hit confidence | low |

## Description

If a lure recipient account is used from a new country after receipt, retained sign-in history may show its first user-country observation during the campaign.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261116-m365-outage-05
// TITLE     : Find first-seen sign-in countries after lure receipt
// HYPOTHESIS: If a lure recipient account is used from a new country after receipt, retained sign-in history may show its first user-country observation during the campaign.
// ATT&CK    : T1078.004 Cloud Accounts
// SOURCE    : https://medium.com/@letvoip_13679/microsoft-365-outage-phishing-ex1550543-lures-and-kql-hunts-f4cca082cc14
// AUTHOR    : krlplm
// =====================================================================

defineTable(name="lure_recipients", start=30d, query={
    #repo="<EMAIL_REPO>" #Vendor="<EMAIL_VENDOR>" // Replace tenant tag values; isolate message-trace/email-gateway records first.
    | @timestamp >= 1794441600000 // Retain messages from 2026-11-12 00:00 UTC onward.
    // VERIFY FIELD: email.from.address†, email.subject†, email.from.name† in parser schema / Event Data Dictionary.
    | ((email.from.address=/@([a-z0-9-]+\.)*(moments-notice\.com|planetmaison\.com|newbooker\.com)$/i) OR ((email.subject=/\bOutage\b/i) AND (email.from.name=/(Outage\s+Notification|Service\s+Health)/i))) // Retain IOC senders OR the paired lure wording.
    // VERIFY FIELD: email.to.address† must be a delivered recipient; split recipient arrays using the tenant parser before this stage.
    | recipientKey := lower(email.to.address) // Normalize recipient UPN for cross-source correlation.
    | recipientKey=* // Drop messages lacking a usable recipient.
    | groupBy([recipientKey], function=min(@timestamp, as=receivedAt), limit=max) // One row per recipient with first observed lure receipt.
}, include=[recipientKey, receivedAt])
| #repo="<SIGNIN_REPO>" #Vendor="<SIGNIN_VENDOR>" // Replace with the tenant Entra sign-in tags; UI must include the full 30-day baseline.
// VERIFY FIELD: event.category†, event.outcome†, user.name†, source.geo.country_iso_code†, source.ip† in parser schema / Event Data Dictionary.
| event.category=/^authentication$/i // Retain sign-in records using the verified category mapping.
| event.outcome=/^success$/i // Focus on successful use; verify parser success semantics.
| user.name=* source.geo.country_iso_code=* // Require a user-country pair that can be baselined.
| recipientKey := lower(user.name) // Normalize sign-in UPN to the delivered recipient identifier.
| match(table="lure_recipients", field=recipientKey, column=recipientKey, include=[receivedAt], strict=true) // Reduce history to campaign recipients without filtering out pre-campaign sign-ins.
| groupBy([recipientKey, source.geo.country_iso_code, receivedAt], function=[min(@timestamp, as=firstSeen), max(@timestamp, as=lastSeen), count(as=signIns), collect([source.ip], limit=10, separator=", ")], limit=max) // Establish first country observation within retained history.
| test(firstSeen >= 1794441600000) // Keep countries absent from the pre-campaign portion of the selected baseline.
| test(firstSeen >= receivedAt) // Require the new country observation to follow lure receipt.
| table([recipientKey, source.geo.country_iso_code, receivedAt, firstSeen, lastSeen, signIns, source.ip], limit=1000) // Present first-seen country candidates with bounded source addresses.
```

## Tuning / false positives

- Travel, VPNs, mobile routing and GeoIP errors create false positives. Extend the pre-campaign baseline where retention permits; review city/ASN and risk context manually for finer new-location analysis.

## Validation

- Verify † field mappings and successful sign-in coverage before filtering. Confirm baseline starts before November 12 and test that an old user-country pair is excluded while a first post-receipt pair remains. Inspect group-limit warnings.

## Triage / next pivots

- Review sign-in device, application, session, MFA outcome and conditional-access context; compare with confirmed click timing and hunt [CTI-20261116-m365-outage-04](review-account-changes-after-lure-receipt.md) changes.

## Notes / limitations

- New means unseen in the selected 30-day history, not globally new or proven malicious. Country-level logic misses city changes within the same country. Missing logs/GeoIP can create apparent novelty. Source IPs are observations, not report IOCs. Falcon Identity Protection is an alternative for supported identity-risk detections; cloud data has no endpoint aid/ComputerName.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
