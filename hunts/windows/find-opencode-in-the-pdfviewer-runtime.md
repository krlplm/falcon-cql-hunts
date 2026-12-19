# Find OpenCode in the PDFViewer runtime

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261209-clickfix-opencode-05` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-09 |
| Source | [ClickFix campaign targets crypto users with AI coding agent](https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/) (Microsoft Threat Intelligence, 2026-12-08) |
| MITRE ATT&CK | T1059.001 PowerShell; T1105 Ingress Tool Transfer |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

The AI runner will start opencode.exe from the PDFViewer opencode directory, optionally with the unattended --auto argument.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261209-clickfix-opencode-05
// TITLE     : Find OpenCode in the PDFViewer runtime
// HYPOTHESIS: The AI runner will start opencode.exe from the PDFViewer opencode directory, optionally with the unattended --auto argument.
// ATT&CK    : T1059.001 PowerShell; T1105 Ingress Tool Transfer
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope to OpenCode process starts.
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^opencode\.exe$/i
// [2] Require the campaign directory; --auto and parent are context, not prerequisites.
| ImageFileName=/\\PDFViewer\\opencode\\/i
// [3] Retain the command and parent to review auto-approval and configuration.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- Review approved administration and known software against the user and host baseline.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to verify event fields, then check a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs to the process tree, associated file, DNS and network events, and nearby logons.

## Notes / limitations

- Environment variables such as OPENCODE_CONFIG and synthetic HOME may not appear in process command lines. Legitimate OpenCode use is possible; --auto is not proof of maliciousness.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
