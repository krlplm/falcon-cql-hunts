# Find browser debugging and profile junction commands

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261209-clickfix-opencode-06` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-09 |
| Source | [ClickFix campaign targets crypto users with AI coding agent](https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/) (Microsoft Threat Intelligence, 2026-12-08) |
| MITRE ATT&CK | T1176.001 Browser Extensions; T1059.001 PowerShell |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

The installer will launch a headless Chromium browser with a remote debugging port or create a junction to a browser User Data directory.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261209-clickfix-opencode-06
// TITLE     : Find browser debugging and profile junction commands
// HYPOTHESIS: The installer will launch a headless Chromium browser with a remote debugging port or create a junction to a browser User Data directory.
// ATT&CK    : T1176.001 Browser Extensions; T1059.001 PowerShell
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/
// AUTHOR    : krlplm
// =====================================================================
// [1] Search Windows process creation for the two profile-manipulation steps.
#event_simpleName=ProcessRollup2 event_platform=Win
// [2] Generic switches and tools are behavioral, not report IOCs.
| case {
    FileName=/^(chrome|msedge|brave|opera)\.exe$/i ParentBaseFileName=/^(powershell|pwsh)\.exe$/i CommandLine=/--headless/i CommandLine=/--remote-debugging-port/i | reason := "headless CDP";
    FileName=/^(cmd|powershell|pwsh)\.exe$/i CommandLine=/(mklink\s+\/J|New-Item[^\r\n]{0,200}-ItemType[\s:]{1,5}Junction)/i CommandLine=/User Data/i | reason := "profile junction";
    *;
  }
| reason=*
// [3] Preserve the full command, including any load-extension switch, for investigation.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, TargetProcessId, ParentProcessId, reason], limit=1000)
```

## Tuning / false positives

- Review approved administration and known software against the user and host baseline.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to verify event fields, then check a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs to the process tree, associated file, DNS and network events, and nearby logons.

## Notes / limitations

- Legitimate browser testing and automation use debugging and junctions. Commands executed within an existing PowerShell process or browser launches with another parent can be missed.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
