# Find campaign senders or outage impersonation patterns

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261117-m365-outage-03` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-11-17 |
| Report / topic | Microsoft / Cofense / Medium — Microsoft 365 outage-lure campaign |
| Source | [High volume phishing campaign uses Microsoft 365 outage lures to target multiple industry sectors](https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/) (Microsoft, 2026-11-16) · **CVE:** n/a |
| MITRE ATT&CK | T1566.002 Spearphishing Link; T1036 Masquerading; T1656 Impersonation (T1656 analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Cloud · Data sources: NG-SIEM email gateway / M365 message trace with content enrichment |
| Recommended window | 2026-11-12 onward through collection on 2026-11-17; begin 24h |
| Query cost | low |
| Hit confidence | medium; content-only matches are low confidence |

## Description

If campaign messages reached the tenant, mail telemetry should contain a sender IOC or a reported subject or display-name pattern.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261117-m365-outage-03
// TITLE     : Find campaign senders or outage impersonation patterns
// HYPOTHESIS: If campaign messages reached the tenant, mail telemetry should contain a sender IOC or a reported subject or display-name pattern.
// ATT&CK    : T1566.002 Spearphishing Link; T1036 Masquerading; T1656 Impersonation (T1656 analyst-mapped)
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/
// AUTHOR    : krlplm
// =====================================================================
#repo="<EMAIL_REPO>" #Vendor="<EMAIL_VENDOR>" // Replace tenant tags to isolate the ingested mail source first.
| @timestamp >= 1794441600000 // Include 2026-11-12 00:00 UTC onward; also set the UI picker.
// VERIFY FIELD: email.from.address†, email.subject†, email.from.name† in parser schema / Event Data Dictionary; run a second pass on envelope sender if stored separately.
| case { // Tag independent OR alternatives, rather than requiring sender AND content.
    email.from.address=/@([a-z0-9-]+\.)*(moments-notice\.com|planetmaison\.com|newbooker\.com)$/i | evidence := "sender IOC";
    email.subject=/(^|[\]\*:]\s*)(Outage\s*[—–-]\s*\S|Strengthen\s*[—–-]\s*Security\s+\S|Restore\s*[—–-]\s*4\s+messages\s+\S)/i | evidence := "subject pattern"; // Review fix: random suffix may be several tokens; external-mail tags may precede it.
    email.from.name=/^[a-z0-9]{3}\s+(Outage Notification|Service Health)$/i | evidence := "display-name pattern";
    *;
  }
| evidence=* // Keep matches to any alternative.
// VERIFY FIELD: email.to.address†, email.message_id†, event.action† in parser schema / Event Data Dictionary.
| table([@timestamp, email.from.address, email.from.name, email.to.address, email.subject, email.message_id, event.action, evidence], limit=1000) // Preserve delivery and recipient pivots.
```

## Tuning / false positives

- Legitimate notices can match subjects/display names. Verify external origin and authentication. [–-] handles typography copied from vendor prose; Restore additionally accepts the reported em dash.

## Validation

- Replace tags and inspect fieldset(); remove case/evidence stages for ingestion control. Test sender-only, each subject-only and display-only examples independently.

## Triage / next pivots

- Inspect envelope sender, delivery action and message body for EX1550543, RESTORE MESSAGES and the 24-hour claim; correlate message IDs to clicks. First-match evidence labels do not enumerate every matched feature.

## Notes / limitations

- All normalized fields are † parser-dependent. Basic message trace may lack subject/display name and require gateway enrichment. Cloud mail has no native Falcon aid/ComputerName. This extends yesterday’s paired-content logic to three independent alternatives and three subject patterns.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
