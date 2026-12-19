# Behavioral: Find web workers spawning Unix shells

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261108-artex-02` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-11-08 |
| Report / topic | Microsoft — ARTEX abuse expands as cybercriminals target financial sector |
| Source | [ARTEX abuse expands as cybercriminals target financial sector](https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/) (Microsoft Security Blog, 2026-11-06) · **CVE:** n/a |
| MITRE ATT&CK | T1505.003 Web Shell, T1059.004 Unix Shell (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `#event_simpleName=ProcessRollup2`; sensor coverage requires validation. |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If related compromise occurred in our estate, we expect web/PHP/Java workers launching Unix shells.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261108-artex-02
// TITLE     : Behavioral: Find web workers spawning Unix shells
// HYPOTHESIS: If related compromise occurred in our estate, we expect web/PHP/Java workers launching Unix shells.
// ATT&CK    : T1505.003 Web Shell, T1059.004 Unix Shell (analyst-mapped)
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/
// AUTHOR    : krlplm
// =====================================================================
// Scope endpoint events to the relevant execution/connection surface.
#event_simpleName=ProcessRollup2 event_platform=Lin
// Behavioral worker selectors include versioned PHP names; not report IOCs.
| ParentBaseFileName=/^(httpd|apache2|nginx|php-fpm[0-9.]*|php[0-9.]*|php-cgi[0-9.]*|java|tomcat[0-9.]*)$/i
// Include dash for Debian/Ubuntu /bin/sh implementations.
| FileName=/^(sh|bash|dash|zsh|ksh)$/i
// Preserve analyst-ready evidence and Falcon identifiers for follow-up.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- Application hooks and maintenance jobs may launch shells. Immediate-parent matching misses intermediate launchers.
- Add reviewed exclusions after behavioral filters using parent plus image path; network host scoping/exclusions must use `aid`.

## Validation

- Pending: paste into Falcon over 1h and check syntax; remove behavioral/IOC filters and joins to confirm base event coverage, then inspect referenced fields with `fieldset()`. For joins, independently confirm matching `aid` and Falcon process IDs in both event types.
- Confirm an approved benign example in a lab and inspect result volume/runtime. Only offline static review was possible; no Falcon execution or positive test is claimed.

## Triage / next pivots

- Pivot on `aid` plus `TargetProcessId` and `ParentProcessId`; inspect parent/child process trees, DNS/connections by `ContextProcessId`, available file writes, and logons ±1h. Confirm authorized activity and timeline before attribution.

## Notes / limitations

- Application hooks and maintenance jobs may launch shells. Immediate-parent matching misses intermediate launchers.
- // TELEMETRY: Linux identity, ancestry and command-line collection vary by sensor/policy. Zero matches do not establish absence. Behavioral evidence does not prove ARTEX attribution or this CVE.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
