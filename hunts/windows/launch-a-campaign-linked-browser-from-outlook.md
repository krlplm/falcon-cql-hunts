# Launch a campaign-linked browser from Outlook

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261117-m365-outage-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-17 |
| Report / topic | Microsoft / Cofense / Medium — Microsoft 365 outage-lure campaign |
| Source | [High volume phishing campaign uses Microsoft 365 outage lures to target multiple industry sectors](https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/) (Microsoft, 2026-11-16) · **CVE:** n/a |
| MITRE ATT&CK | T1204.001 Malicious Link; T1566.002 Spearphishing Link |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=ProcessRollup2` |
| Recommended window | 2026-11-12 onward through collection on 2026-11-17; begin 24h |
| Query cost | low |
| Hit confidence | low fidelity for user intent; medium for mail-linked launch |

## Description

If a user follows campaign mail and starts a browser, Falcon may record Outlook spawning a browser with a campaign host argument.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261117-m365-outage-04
// TITLE     : Launch a campaign-linked browser from Outlook
// HYPOTHESIS: If a user follows campaign mail and starts a browser, Falcon may record Outlook spawning a browser with a campaign host argument.
// ATT&CK    : T1204.001 Malicious Link; T1566.002 Spearphishing Link
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/
// AUTHOR    : krlplm
// =====================================================================
#event_simpleName=ProcessRollup2 event_platform=Win // Scope to process creation with parent context.
| @timestamp >= 1794441600000 // Focus on the outage window selected in the UI.
| in(field=ParentBaseFileName, values=["OUTLOOK.EXE","olk.exe"], ignoreCase=true) // Generic mail clients: behavioral, not report IOCs.
| in(field=FileName, values=["msedge.exe","chrome.exe","firefox.exe"], ignoreCase=true) // Generic browsers: behavioral, not report IOCs.
| CommandLine=/https?:\/\/(reallifeaccounting\.com|outagefixed\.sbs|outagerestored\.sbs|url\.newbooker\.com|url7489\.newbooker\.com|u113727626\.ct\.sendgrid\.net|u118254266\.ct\.sendgrid\.net|u118250677\.ct\.sendgrid\.net)([\/:?#"\s]|$)/i // Enrich the behavior with exact campaign destination/tracking-host context.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ParentProcessId, FileName, ImageFileName, CommandLine, TargetProcessId], limit=1000) // Keep the tree for click investigation.
```

## Tuning / false positives

- Automated processing can launch browsers. Verify image paths and ancestry rather than trusting basenames alone.

## Validation

- Remove the command-line predicate for a mail/browser control, inspect fieldset(), and test host-boundary rejection of unrelated suffixes.

## Triage / next pivots

- Correlate receipt and Safe Links evidence. For affected users, review NG-SIEM Entra/M365 audit for inbox/forwarding rules, MFA-method registration, OAuth grants and unusual sign-ins ±1h, extending several days. Filter configured audit #repo/#Vendor first. // VERIFY FIELD: user.name†, user.id†, event.action†, event.outcome†, source.ip† and audit operation fields in the parser. These are investigation targets, not observed campaign actions.

## Notes / limitations

- The parent/child pattern is behavioral; the host predicate is explicitly IOC enrichment. It misses redirects, Safe Links wrapping, broker launches and browser reuse. CommandLine is a process argument, not HTTP telemetry. A general non-Microsoft-URL expansion is LOW FIDELITY: remove the IOC predicate, extract/validate the host against tenant-approved Microsoft destinations and review all results manually. This hunt uses the richer exact-host context rather than repeating yesterday’s general external-link query.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
