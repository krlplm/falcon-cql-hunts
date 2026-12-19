# Behavioral: Find cron installation by service accounts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261108-artex-05` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-11-08 |
| Report / topic | Microsoft — ARTEX abuse expands as cybercriminals target financial sector |
| Source | [ARTEX abuse expands as cybercriminals target financial sector](https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/) (Microsoft Security Blog, 2026-11-06) · **CVE:** n/a |
| MITRE ATT&CK | T1053.003 Cron (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `#event_simpleName=ProcessRollup2`; sensor coverage requires validation. |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | low |

## Description

If related compromise occurred in our estate, we expect web or service identities installing crontabs or writing cron configuration through shells.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261108-artex-05
// TITLE     : Behavioral: Find cron installation by service accounts
// HYPOTHESIS: If related compromise occurred in our estate, we expect web or service identities installing crontabs or writing cron configuration through shells.
// ATT&CK    : T1053.003 Cron (analyst-mapped)
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/
// AUTHOR    : krlplm
// =====================================================================
// Scope endpoint events to the relevant execution/connection surface.
#event_simpleName=ProcessRollup2 event_platform=Lin
// Generic service-account examples, not source IOCs; adapt to inventory.
| UserName=/^(www-data|apache|nginx|httpd|tomcat|git)$/i
// Branches contain filters and assignments only; require installation-like activity.
| case {
    FileName=/^crontab$/i CommandLine=/crontab\s+(-u\s+\S+\s+)?(-|[^-\s]\S*)\s*$/i | signal := "crontab-install-candidate";  // reviewer fix: file or stdin install only (excludes -l/-r/-e)
    FileName=/^(sh|bash|dash|zsh|ksh)$/i CommandLine=/>\s*[^\s]*\/(etc\/cron[^\s]*|var\/spool\/cron[^\s]*)/i | signal := "cron-write-candidate";
    *;
  }
// Retain tagged candidates requiring actual crontab-content verification.
| signal=*
// Preserve analyst-ready evidence and Falcon identifiers for follow-up.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- Deployments may install crontabs. Only file/stdin installs (`crontab FILE`, `crontab -`) are tagged; interactive `-e` edits are not. Escalated accounts and non-shell writers can evade these selectors.
- Add reviewed exclusions after behavioral filters using parent plus image path; network host scoping/exclusions must use `aid`.

## Validation

- Pending: paste into Falcon over 1h and check syntax; remove behavioral/IOC filters and joins to confirm base event coverage, then inspect referenced fields with `fieldset()`. For joins, independently confirm matching `aid` and Falcon process IDs in both event types.
- Confirm an approved benign example in a lab and inspect result volume/runtime. Only offline static review was possible; no Falcon execution or positive test is claimed.

## Triage / next pivots

- Pivot on `aid` plus `TargetProcessId` and `ParentProcessId`; inspect parent/child process trees, DNS/connections by `ContextProcessId`, available file writes, and logons ±1h. Confirm authorized activity and timeline before attribution.

## Notes / limitations

- Deployments may install crontabs. Only file/stdin installs (`crontab FILE`, `crontab -`) are tagged; interactive `-e` edits are not. Escalated accounts and non-shell writers can evade these selectors.
- // TELEMETRY: Linux identity, ancestry and command-line collection vary by sensor/policy. Zero matches do not establish absence. Behavioral evidence does not prove ARTEX attribution or this CVE.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
