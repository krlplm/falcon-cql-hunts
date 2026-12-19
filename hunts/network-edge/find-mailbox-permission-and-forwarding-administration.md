# Find mailbox permission and forwarding administration

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261209-exchange-owa-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-09 |
| Source | [Ismail Tasdelen: Microsoft Exchange Server CVE-2026–145693](https://ismailtasdelen.medium.com/microsoft-exchange-server-cve-2026-145693-what-the-critical-owa-zero-day-means-and-how-to-mitigate-3c8066723507); [Travis Ray Caverhill: Exchange Has an Actively Exploited Zero-Day](https://medium.com/@saltinehacker/exchange-has-an-actively-exploited-zero-day-and-no-patch-yet-241322b044fd); [Lalatendu Keshari Swain: Microsoft Exchange OWA Zero-Day](https://lalatenduswain.medium.com/microsoft-exchange-owa-zero-day-cve-2026-145693-actively-exploited-check-and-mitigate-0832eb15b009) |
| MITRE ATT&CK | T1098.002 Additional Email Delegate Permissions; T1114.002 Remote Email Collection; T1114.003 Email Forwarding Rule; T1534 Internal Spearphishing (analyst-mapped) |
| CVE | CVE-2026-145693 |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

A mailbox operator may run Exchange shell commands granting folder permissions or setting inbox rules and forwarding, a persistence risk illustrated by the earlier OWAReaper campaign.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261209-exchange-owa-02
// TITLE     : Find mailbox permission and forwarding administration
// HYPOTHESIS: A mailbox operator may run Exchange shell commands granting folder permissions or setting inbox rules and forwarding, a persistence risk illustrated by the earlier OWAReaper campaign.
// ATT&CK    : T1098.002 Additional Email Delegate Permissions; T1114.002 Remote Email Collection; T1114.003 Email Forwarding Rule; T1534 Internal Spearphishing (analyst-mapped)
// SOURCE    : https://ismailtasdelen.medium.com/microsoft-exchange-server-cve-2026-145693-what-the-critical-owa-zero-day-means-and-how-to-mitigate-3c8066723507 ; https://medium.com/@saltinehacker/exchange-has-an-actively-exploited-zero-day-and-no-patch-yet-241322b044fd ; https://lalatenduswain.medium.com/microsoft-exchange-owa-zero-day-cve-2026-145693-actively-exploited-check-and-mitigate-0832eb15b009
// AUTHOR    : krlplm
// =====================================================================
// [1] Restrict this complementary process hunt to Exchange server aids in the UI.
#event_simpleName=ProcessRollup2 event_platform=Win
// [2] Generic Exchange administrative commands are behavioral, not report IOCs.
| case {
    CommandLine=/(Add-MailboxFolderPermission|Set-MailboxFolderPermission)/i CommandLine=/(Owner|Editor|Reviewer)/i | reason := "folder permission grant";
    CommandLine=/(New-InboxRule|Set-InboxRule)/i CommandLine=/-(ForwardTo|ForwardAsAttachmentTo|RedirectTo)/i | reason := "inbox forwarding rule";
    CommandLine=/Set-Mailbox/i CommandLine=/-ForwardingSmtpAddress/i | reason := "mailbox forwarding";
    *;
  }
| reason=*
// [3] Show the command and actor for comparison with authorized delegation.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, TargetProcessId, reason], limit=1000)
```

## Tuning / false positives

- Review approved administration and known software against the user and host baseline.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to verify event fields, then check a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs to the process tree, associated file, DNS and network events, and nearby logons.

## Notes / limitations

- Low fidelity: legitimate delegates and forwarding are common. Browser-driven XSS actions do not necessarily create endpoint processes; use Exchange admin audit, mailbox audit and M365 logs. OWAReaper is historical precedent, not attributed to this CVE.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
