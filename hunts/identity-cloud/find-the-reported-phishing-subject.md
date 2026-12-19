# Find the reported phishing subject

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261118-kaspersky-01` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-11-18 |
| Report / topic | Kaspersky — Microsoft 365 outage phishing |
| Source | [Phishing scheme exploiting Microsoft outage](https://www.kaspersky.com/blog/microsoft-365-outage-phishing/56724/) (Kaspersky, 2026-11) · **CVE:** n/a |
| MITRE ATT&CK | T1566.002 Spearphishing Link (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: NG-SIEM · Data sources: NG-SIEM email gateway or M365 message trace† |
| Recommended window | 2026-11-12 00:00 UTC onward |
| Query cost | low |
| Hit confidence | medium |

## Description

If the reported lure reached a monitored mailbox, message trace may contain its exact subject.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261118-kaspersky-01
// TITLE     : Find the reported phishing subject
// HYPOTHESIS: If the reported lure reached a monitored mailbox, message trace may contain its exact subject.
// ATT&CK    : T1566.002 Spearphishing Link
// SOURCE    : https://www.kaspersky.com/blog/microsoft-365-outage-phishing/56724/
// AUTHOR    : krlplm
// =====================================================================
// Set UI time to 2026-11-12 00:00 UTC onward.
// VERIFY FIELD: #repo, #Vendor and email.subject† are parser/tenant dependent; replace tag values with actual email source.
#repo="<email_repo>" #Vendor="<email_vendor>"
// Exact report subject, case-insensitive.
| email.subject=/Outlook is disconnected after the Microsoft 365 outage/i  // unanchored (review fix): gateways often prefix tags such as [External] or RE:
// VERIFY FIELD: email.from.address†, email.to.address†, email.message_id†.
| table([@timestamp, email.subject, email.from.address, email.to.address, email.message_id], limit=1000)
```

## Tuning / false positives

- Legitimate messages may reuse the subject; confirm sender, delivery and link in gateway evidence.

## Validation

- Check syntax in the tenant over a short window; remove the behavior or IOC filter and use `fieldset()` to verify source events and fields. Test representative positive events where authorized.

## Triage / next pivots

- Pivot on `aid` and the process IDs to the parent/child tree, DNS, network, file writes and host logons ±1 hour where applicable; investigate identity or message context for third-party logs.

## Notes / limitations

- Replace placeholder tags and normalized fields with your parser schema; no domain or IP IOC is supplied.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
