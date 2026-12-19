# Find extension, staging and prompt artifacts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261209-clickfix-opencode-07` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-09 |
| Source | [ClickFix campaign targets crypto users with AI coding agent](https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/) (Microsoft Threat Intelligence, 2026-12-08) |
| MITRE ATT&CK | T1176.001 Browser Extensions; T1539 Steal Web Session Cookie; T1074.001 Local Data Staging; T1560.001 Archive via Utility |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `NewScriptWritten, NewExecutableWritten, PeFileWritten, FileCreateInfo, ZipFileWritten, ProcessRollup2` |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

The installer or fallback task will write PDFViewer AI files, extension paths, Secure Preferences, rescue_stage1 files or a stage1 archive.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261209-clickfix-opencode-07
// TITLE     : Find extension, staging and prompt artifacts
// HYPOTHESIS: The installer or fallback task will write PDFViewer AI files, extension paths, Secure Preferences, rescue_stage1 files or a stage1 archive.
// ATT&CK    : T1176.001 Browser Extensions; T1539 Steal Web Session Cookie; T1074.001 Local Data Staging; T1560.001 Archive via Utility
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/
// AUTHOR    : krlplm
// =====================================================================
// [1] Inspect file writes and commands; some generic file events are sensor-dependent.
// VERIFY FIELD: FileCreateInfo and ZipFileWritten † and their TargetFileName coverage in the Event Data Dictionary.
// TELEMETRY: File event coverage depends on policy; directories and JSON files may not generate these events.
#event_simpleName=/^(NewScriptWritten|NewExecutableWritten|PeFileWritten|FileCreateInfo|ZipFileWritten|ProcessRollup2)$/ event_platform=Win
// [2] Match reported artifact paths and extension ID; Secure Preferences is a behavioral lead.
| case {
    TargetFileName=/\\rescue_stage1(\\|$)/i | reason := "rescue staging";
    TargetFileName=/\\stage1_[^\\]{1,128}\.zip$/i | reason := "stage archive";
    TargetFileName=/\\PDFViewer\\ai\\(payload\.json|prompt\.md|opencode\.json|attempt_run\.cmd)$/i | reason := "AI artifact";
    TargetFileName=/\\PDFViewerExt\\/i | reason := "extension directory";
    TargetFileName=/kklpcoclpjjfiboodbmcpogicnanoopp/i | reason := "extension ID";
    CommandLine=/kklpcoclpjjfiboodbmcpogicnanoopp/i | reason := "extension ID in command";
    #event_simpleName=ProcessRollup2 CommandLine=/(rescue_stage1|stage1_[^\s\\"']{1,128}\.zip)/i | reason := "staging or archive command";  // REVIEW: fallback prompt staging via opencode/powershell
    // REVIEW: Secure Preferences branch removed - browsers rewrite it constantly and it would fill the 1000-row table; pivot on it only from a confirmed host.
    *;
  }
| reason=*
// [3] Show the writer process ID for attribution; verify PowerShell via process pivot.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, TargetFileName, FileName, CommandLine, ContextProcessId, TargetProcessId, reason], limit=1000)
```

## Tuning / false positives

- Review approved administration and known software against the user and host baseline.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to verify event fields, then check a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs to the process tree, associated file, DNS and network events, and nearby logons.

## Notes / limitations

- Secure Preferences writes are common, so they are not matched here; on a confirmed host, look for a Secure Preferences write whose ContextProcessId resolves to powershell.exe. The rescue archive is instructed by the fallback prompt, not necessarily observed on every host.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
