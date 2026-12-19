# Find reported senders and outage-themed mail lures

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261116-m365-outage-02` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-11-16 |
| Report / topic | Medium / MAG212 CYBER — Microsoft 365 Outage Phishing: EX1550543 Lures and KQL Hunts |
| Source | [Microsoft 365 Outage Phishing: EX1550543 Lures and KQL Hunts](https://medium.com/@letvoip_13679/microsoft-365-outage-phishing-ex1550543-lures-and-kql-hunts-f4cca082cc14) (Medium / MAG212 CYBER, 2026-11-15) · **CVE:** n/a |
| MITRE ATT&CK | T1566.002 Spearphishing Link; T1656 Impersonation (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Cloud · Data sources: NG-SIEM email gateway / Microsoft 365 message trace |
| Recommended window | 2026-11-12 onward |
| Query cost | low |
| Hit confidence | medium |

## Description

If campaign mail reached the tenant, message telemetry should contain a reported sender or the paired outage subject and service-health display name.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261116-m365-outage-02
// TITLE     : Find reported senders and outage-themed mail lures
// HYPOTHESIS: If campaign mail reached the tenant, message telemetry should contain a reported sender or the paired outage subject and service-health display name.
// ATT&CK    : T1566.002 Spearphishing Link; T1656 Impersonation
// SOURCE    : https://medium.com/@letvoip_13679/microsoft-365-outage-phishing-ex1550543-lures-and-kql-hunts-f4cca082cc14
// AUTHOR    : krlplm
// =====================================================================

#repo="<EMAIL_REPO>" #Vendor="<EMAIL_VENDOR>" // Replace tenant tag values to search only the ingested message source.
| @timestamp >= 1794441600000 // Include messages from 2026-11-12 00:00 UTC onward.
// VERIFY FIELD: email.from.address†, email.subject†, email.from.name† in parser schema / Event Data Dictionary.
| ((email.from.address=/@([a-z0-9-]+\.)*(moments-notice\.com|planetmaison\.com|newbooker\.com)$/i) OR ((email.subject=/\bOutage\b/i) AND (email.from.name=/(Outage\s+Notification|Service\s+Health)/i))) // Retain IOC senders OR the paired lure wording.
// VERIFY FIELD: email.to.address†, email.message_id†, event.action† in parser schema / Event Data Dictionary.
| table([@timestamp, email.from.address, email.from.name, email.to.address, email.subject, email.message_id, event.action], limit=1000) // Keep recipients and message IDs for delivery and click pivots.
```

## Tuning / false positives

- Verify external sender status using tenant accepted domains and authentication results. Legitimate internal outage notices can match. Optional strict subject refinement: `email.subject=/^Outage[\s\u200a]*[—–-][\s\u200a]*[A-Za-z0-9]{6}\s*$/i`; broad matching avoids losing typography variants.

## Validation

- Replace tag placeholders, confirm fields with fieldset(), remove the lure predicate to check ingestion, then verify matching versus unrelated senders and paired versus unpaired wording.

## Triage / next pivots

- Confirm delivery disposition, extract delivered recipient UPNs and message IDs, and review Safe Links click-through records by message ID in the appropriate Microsoft data source.

## Notes / limitations

- All normalized fields are † parser-dependent; map them before execution. The subject/display-name branch is a lower-confidence pattern, not a domain IOC hit. The held-message/24-hour claim and EX1550543 are corroboration in message content; no body field is assumed. Cloud messages have no Falcon aid/ComputerName.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
