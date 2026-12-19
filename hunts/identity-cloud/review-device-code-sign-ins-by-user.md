# Review device code sign-ins by user

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261118-kaspersky-02` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-11-18 |
| Report / topic | Kaspersky — Microsoft 365 outage phishing |
| Source | [Phishing scheme exploiting Microsoft outage](https://www.kaspersky.com/blog/microsoft-365-outage-phishing/56724/) (Kaspersky, 2026-11) · **CVE:** n/a |
| MITRE ATT&CK | T1528 Steal Application Access Token, T1078.004 Cloud Accounts, T1566.002 Spearphishing Link (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: NG-SIEM · Data sources: NG-SIEM Entra sign-in logs† |
| Recommended window | 2026-11-12 00:00 UTC onward |
| Query cost | medium |
| Hit confidence | low |

## Description

If an adversary used a device-code lure, Entra sign-in logs may show deviceCode authentication for the affected user.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261118-kaspersky-02
// TITLE     : Review device code sign-ins by user
// HYPOTHESIS: If an adversary used a device-code lure, Entra sign-in logs may show deviceCode authentication for the affected user.
// ATT&CK    : T1528 Steal Application Access Token, T1078.004 Cloud Accounts, T1566.002 Spearphishing Link
// SOURCE    : https://www.kaspersky.com/blog/microsoft-365-outage-phishing/56724/
// AUTHOR    : krlplm
// =====================================================================
// Set UI time to 2026-11-12 00:00 UTC onward.
// VERIFY FIELD: #repo, #Vendor, authentication.protocol†; replace tag values and flow field with your Entra parser schema.
#repo="<entra_repo>" #Vendor="<entra_vendor>"
// deviceCode is the protocol/flow value, not proof of phishing.
| authentication.protocol=/^deviceCode$/i
// VERIFY FIELD: user.name†, source.ip†, application.name†.
| groupBy([user.name], function=[count(as=signins), collect([source.ip, application.name], limit=30, separator=" | "), min(@timestamp, as=firstSeen), max(@timestamp, as=lastSeen)], limit=max)
// Show users and observed sources/apps for review.
| table([user.name, signins, source.ip, application.name, firstSeen, lastSeen], limit=5000)
```

## Tuning / false positives

- Device code flows are legitimate for some clients; compare source, app, user, device and expected workflow.

## Validation

- Check syntax in the tenant over a short window; remove the behavior or IOC filter and use `fieldset()` to verify source events and fields. Test representative positive events where authorized.

## Triage / next pivots

- Pivot on `aid` and the process IDs to the parent/child tree, DNS, network, file writes and host logons ±1 hour where applicable; investigate identity or message context for third-party logs.

## Notes / limitations

- Parser fields and flow representation must be verified. Password fallback is not necessarily visible in this device-code filter.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
