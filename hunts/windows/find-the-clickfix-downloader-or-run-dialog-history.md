# Find the ClickFix downloader or Run dialog history

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261209-clickfix-opencode-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-09 |
| Source | [ClickFix campaign targets crypto users with AI coding agent](https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/) (Microsoft Threat Intelligence, 2026-12-08) |
| MITRE ATT&CK | T1204.004 Malicious Copy and Paste; T1059.001 PowerShell; T1553.005 Mark-of-the-Web Bypass; T1105 Ingress Tool Transfer |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2, RegGenericValueUpdate` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

The pasted PowerShell downloader will reference wln.ink/i or i.ps1 with Unblock-File, or RunMRU telemetry will record that command.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261209-clickfix-opencode-02
// TITLE     : Find the ClickFix downloader or Run dialog history
// HYPOTHESIS: The pasted PowerShell downloader will reference wln.ink/i or i.ps1 with Unblock-File, or RunMRU telemetry will record that command.
// ATT&CK    : T1204.004 Malicious Copy and Paste; T1059.001 PowerShell; T1553.005 Mark-of-the-Web Bypass; T1105 Ingress Tool Transfer
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/
// AUTHOR    : krlplm
// =====================================================================
// [1] Search PowerShell starts and monitored registry changes.
// The source URL is refanged from hxxps://wln[.]ink/i.
#event_simpleName=/^(ProcessRollup2|RegGenericValueUpdate)$/ event_platform=Win
// [2] Preserve non-Explorer parents: the Run dialog is a useful pivot, not a requirement.
// TELEMETRY: RegGenericValueUpdate coverage of RunMRU depends on policy and sensor.
| case {
    #event_simpleName=ProcessRollup2 FileName=/^(powershell|pwsh)\.exe$/i CommandLine=/wln\.ink\/i([^A-Za-z0-9]|$)/i | reason := "installer URL";
    #event_simpleName=ProcessRollup2 FileName=/^(powershell|pwsh)\.exe$/i CommandLine=/(^|[\\\/\s"'])i\.ps1([^A-Za-z0-9]|$)/i CommandLine=/Unblock-File/i | reason := "installer and unblock";  // REVIEW: bounded so run-ai.ps1 does not match
    #event_simpleName=RegGenericValueUpdate RegObjectName=/\\RunMRU(\\|$)/i RegStringValue=/wln\.ink\/i([^A-Za-z0-9]|$)/i | reason := "RunMRU installer URL";
    #event_simpleName=RegGenericValueUpdate RegObjectName=/\\RunMRU(\\|$)/i RegStringValue=/(^|[\\\/\s"'])i\.ps1([^A-Za-z0-9]|$)/i RegStringValue=/Unblock-File/i | reason := "RunMRU installer and unblock";
    *;
  }
| reason=*
// [3] Expose command, registry evidence, and process lineage for review.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, RegObjectName, RegValueName, RegStringValue, TargetProcessId, ContextProcessId, reason], limit=1000)
```

## Tuning / false positives

- Review approved administration and known software against the user and host baseline.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to verify event fields, then check a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs to the process tree, associated file, DNS and network events, and nearby logons.

## Notes / limitations

- Explorer parent is consistent with Run but does not establish user intent; encoded commands and unmonitored registry writes may be missed.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
