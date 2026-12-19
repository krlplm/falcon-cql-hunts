# Review account changes after lure receipt

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261116-m365-outage-04` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-11-16 |
| Report / topic | Medium / MAG212 CYBER — Microsoft 365 Outage Phishing: EX1550543 Lures and KQL Hunts |
| Source | [Microsoft 365 Outage Phishing: EX1550543 Lures and KQL Hunts](https://medium.com/@letvoip_13679/microsoft-365-outage-phishing-ex1550543-lures-and-kql-hunts-f4cca082cc14) (Medium / MAG212 CYBER, 2026-11-15) · **CVE:** n/a |
| MITRE ATT&CK | T1564.008 Email Hiding Rules; T1098.005 Device Registration (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Cloud · Data sources: NG-SIEM Entra ID / M365 audit plus email telemetry |
| Recommended window | Last 30 days for recipient table; main audit 2026-11-12 onward |
| Query cost | high |
| Hit confidence | low until changes verified |

## Description

If a lure recipient suffers account takeover, subsequent cloud audit records may show inbox-rule changes or new authentication methods.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261116-m365-outage-04
// TITLE     : Review account changes after lure receipt
// HYPOTHESIS: If a lure recipient suffers account takeover, subsequent cloud audit records may show inbox-rule changes or new authentication methods.
// ATT&CK    : T1564.008 Email Hiding Rules; T1098.005 Device Registration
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
| #repo="<AUDIT_REPO>" #Vendor="<AUDIT_VENDOR>" // Replace with the ingested Entra/M365 audit source tags.
| @timestamp >= 1794441600000 // Search account changes during the campaign period.
// VERIFY FIELD: event.action†, user.target.name†, user.name† in parser schema / Event Data Dictionary; validate exact action labels.
| in(field=event.action, values=["New-InboxRule","Set-InboxRule","User registered security info","Admin registered security info"], ignoreCase=true) // Generic audit labels: map MFA labels to your parser; not campaign IOCs.
| recipientKey := lower(user.target.name) // Map affected mailbox / MFA target UPN here, not necessarily the initiating actor.
| match(table="lure_recipients", field=recipientKey, column=recipientKey, include=[receivedAt], strict=true) // Restrict to delivered lure recipients.
| test(@timestamp >= receivedAt) // Require the action to follow observed receipt.
| table([@timestamp, recipientKey, receivedAt, user.name, user.target.name, event.action], limit=1000) // Preserve actor versus target for investigation.
```

## Tuning / false positives

- Legitimate user rules and MFA enrollment are frequent. Inspect rule conditions/actions and authentication-method details in the raw audit event. T1564.008 applies only to concealment rules; T1098.005 applies only when registration adds an authentication device.

## Validation

- Verify both repo/tag mappings and all † fields with fieldset(); confirm target-versus-actor semantics and action spellings against real records. Check recipient-table retention and group-limit warnings; compare a known delivered message and benign account change.

## Triage / next pivots

- Review rule forwarding/deletion destinations and newly registered devices, initiator identity and sign-ins; prioritize confirmed clickers and validate with the user through the incident workflow.

## Notes / limitations

- These are follow-up hypotheses from the article, not confirmed attacker actions. Some MFA changes map to T1098 rather than device registration. Separate cloud identities from endpoint UserName; no aid/ComputerName exists here. Falcon Identity Protection can provide alternative account-risk context where licensed; verify available cloud coverage.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
