# Behavioral: Find netcat shell channels

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261108-artex-06` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-11-08 |
| Report / topic | Microsoft — ARTEX abuse expands as cybercriminals target financial sector |
| Source | [ARTEX abuse expands as cybercriminals target financial sector](https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/) (Microsoft Security Blog, 2026-11-06) · **CVE:** n/a |
| MITRE ATT&CK | T1059.004 Unix Shell, T1095 Non-Application Layer Protocol (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `#event_simpleName=ProcessRollup2`; sensor coverage requires validation. |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If related compromise occurred in our estate, we expect netcat shell-execution flags or FIFO-based interactive shell pipelines.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261108-artex-06
// TITLE     : Behavioral: Find netcat shell channels
// HYPOTHESIS: If related compromise occurred in our estate, we expect netcat shell-execution flags or FIFO-based interactive shell pipelines.
// ATT&CK    : T1059.004 Unix Shell, T1095 Non-Application Layer Protocol (analyst-mapped)
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/
// AUTHOR    : krlplm
// =====================================================================
// Scope endpoint events to the relevant execution/connection surface.
#event_simpleName=ProcessRollup2 event_platform=Lin
// Generic behavioral tools, not report payload names.
| FileName=/^(nc|netcat|ncat|sh|bash|dash|zsh|ksh)$/i
// Tag common shell-channel patterns; confirm reverse direction using connection telemetry.
| case {
    FileName=/^(nc|netcat|ncat)$/i CommandLine=/\s(-e|-c|--exec|--sh-exec)\s+[^\s]*(sh|bash|dash|zsh|ksh)\b/i | signal := "netcat-exec";
    FileName=/^(sh|bash|dash|zsh|ksh)$/i CommandLine=/mkfifo/i CommandLine=/(\bnc\b|netcat|ncat)/i CommandLine=/(sh|bash|dash|zsh|ksh)\s+-i/i | signal := "fifo-shell";
    *;
  }
// Discard untagged starts to focus triage on possible shell channels.
| signal=*
// Preserve analyst-ready evidence and Falcon identifiers for follow-up.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- Authorized penetration tests and troubleshooting can match. Netcat implementations differ; these are analyst patterns, not reconstructed Figure 1 commands.
- Add reviewed exclusions after behavioral filters using parent plus image path; network host scoping/exclusions must use `aid`.

## Validation

- Pending: paste into Falcon over 1h and check syntax; remove behavioral/IOC filters and joins to confirm base event coverage, then inspect referenced fields with `fieldset()`. For joins, independently confirm matching `aid` and Falcon process IDs in both event types.
- Confirm an approved benign example in a lab and inspect result volume/runtime. Only offline static review was possible; no Falcon execution or positive test is claimed.

## Triage / next pivots

- Pivot on `aid` plus `TargetProcessId` and `ParentProcessId`; inspect parent/child process trees, DNS/connections by `ContextProcessId`, available file writes, and logons ±1h. Confirm authorized activity and timeline before attribution.

## Notes / limitations

- Authorized penetration tests and troubleshooting can match. Netcat implementations differ; these are analyst patterns, not reconstructed Figure 1 commands.
- // TELEMETRY: Linux identity, ancestry and command-line collection vary by sensor/policy. Zero matches do not establish absence. Behavioral evidence does not prove ARTEX attribution or this CVE.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
