# Behavioral: Find download and chmod shell chains

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261108-artex-03` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-11-08 |
| Report / topic | Microsoft — ARTEX abuse expands as cybercriminals target financial sector |
| Source | [ARTEX abuse expands as cybercriminals target financial sector](https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/) (Microsoft Security Blog, 2026-11-06) · **CVE:** n/a |
| MITRE ATT&CK | T1105 Ingress Tool Transfer, T1222.002 Linux and Mac File and Directory Permissions Modification (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `#event_simpleName=ProcessRollup2`; sensor coverage requires validation. |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If related compromise occurred in our estate, we expect shell command lines containing download utilities followed by executable permission changes in temporary staging locations.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261108-artex-03
// TITLE     : Behavioral: Find download and chmod shell chains
// HYPOTHESIS: If related compromise occurred in our estate, we expect shell command lines containing download utilities followed by executable permission changes in temporary staging locations.
// ATT&CK    : T1105 Ingress Tool Transfer, T1222.002 Linux and Mac File and Directory Permissions Modification (analyst-mapped)
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/
// AUTHOR    : krlplm
// =====================================================================
// Scope endpoint events to the relevant execution/connection surface.
#event_simpleName=ProcessRollup2 event_platform=Lin
// Behavioral shell list; no Figure 1 commands are available in the supplied text.
| FileName=/^(sh|bash|dash|zsh|ksh)$/i
// Require downloader text before chmod; this is an analyst-derived pattern, not a campaign command.
| CommandLine=/(curl|wget|netcat|\bnc\b).*chmod\s+([ugoa]*\+x|[0-7]{3,4})\b/i  // reviewer fix: also catch numeric modes (755/777)
// Behavioral staging directories, not RAT paths or filenames.
| CommandLine=/\/(tmp|dev\/shm|var\/tmp)\//i
// Preserve analyst-ready evidence and Falcon identifiers for follow-up.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- Installers commonly download and chmod. Co-occurrence does not prove a successful transfer; downloads and chmod run as separate commands are missed. Numeric modes match any octal mode, so review for 755/777-style execute bits.
- Add reviewed exclusions after behavioral filters using parent plus image path; network host scoping/exclusions must use `aid`.

## Validation

- Pending: paste into Falcon over 1h and check syntax; remove behavioral/IOC filters and joins to confirm base event coverage, then inspect referenced fields with `fieldset()`. For joins, independently confirm matching `aid` and Falcon process IDs in both event types.
- Confirm an approved benign example in a lab and inspect result volume/runtime. Only offline static review was possible; no Falcon execution or positive test is claimed.

## Triage / next pivots

- Pivot on `aid` plus `TargetProcessId` and `ParentProcessId`; inspect parent/child process trees, DNS/connections by `ContextProcessId`, available file writes, and logons ±1h. Confirm authorized activity and timeline before attribution.

## Notes / limitations

- Installers commonly download and chmod. Co-occurrence does not prove a successful transfer; downloads and chmod run as separate commands are missed. Numeric modes match any octal mode, so review for 755/777-style execute bits.
- // TELEMETRY: Linux identity, ancestry and command-line collection vary by sensor/policy. Zero matches do not establish absence. Behavioral evidence does not prove ARTEX attribution or this CVE.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
