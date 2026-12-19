# Find PowerShell scheduled-task creation

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261112-citrus-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-12 |
| Report / topic | Securelist — Citrus Ransomware: VLESS for traffic, Sn00py for encryption, and LLMs lending a hand |
| Source | [Citrus Ransomware: VLESS for traffic, Sn00py for encryption, and LLMs lending a hand](https://securelist.com/citrus-ransomware/121879/) (Securelist, 2026-11-11) · **CVE:** n/a |
| MITRE ATT&CK | T1053.005 Scheduled Task; T1059.001 PowerShell (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=ProcessRollup2`; policy/sensor dependencies noted inline. |
| Recommended window | 24h initially; widen to 7d |
| Query cost | low |
| Hit confidence | medium for triage; low for campaign attribution |

## Description

If Citrus created persistence through PowerShell, we expect task API commands or schtasks children of PowerShell.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261112-citrus-04
// TITLE     : Find PowerShell scheduled-task creation
// HYPOTHESIS: If Citrus created persistence through PowerShell, we expect task API commands or schtasks children of PowerShell.
// ATT&CK    : T1053.005 Scheduled Task; T1059.001 PowerShell
// SOURCE    : https://securelist.com/citrus-ransomware/121879/
// AUTHOR    : krlplm
// =====================================================================
// Scope sensor events before content filters.
#event_simpleName=ProcessRollup2 event_platform=Win
// Behavioral implementations inferred from the source description, not exact observed commands.
| case {
    FileName=/^(powershell|pwsh)\.exe$/i CommandLine=/(Register-ScheduledTask|New-ScheduledTask)/i | method := "PowerShell task API";
    FileName=/^schtasks\.exe$/i ParentBaseFileName=/^(powershell|pwsh)\.exe$/i CommandLine=/\/create\b/i | method := "PowerShell child schtasks";
    *;
  }
// Keep creation candidates only.
| method=*
// Present stable evidence columns; ComputerName may be absent, so retain aid.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, TargetProcessId, ParentProcessId, method], limit=1000)
```

## Tuning / false positives

- Administrative task automation is common; review task action, writer and schedule before exclusions. Add exclusions only after positive filters, using reviewed parent+image path or `aid`; no blanket exclusions supplied.

## Validation

- Not tenant-tested. Run the event/platform scope alone over 1h, append `| fieldset()`, and confirm input fields and collection volume. Restore filters incrementally; check a known retained IOC or safe historical behavior example. Confirm † schemas in the Event Data Dictionary before use. Check join/group truncation and the 1,000-row output cap; narrow or chunk the window if reached.

## Triage / next pivots

- Resolve event `ContextProcessId` to ProcessRollup2 `TargetProcessId` on the same `aid`. Inspect parent/child processes, DNS/network connections and file writes by that process; review host logons ±1h. For process hits, use `TargetProcessId` directly.

## Notes / limitations

- Pivot ScheduledTaskRegistered for task actions and the literal task names Java rpchost agent, KasperskyAgentInstallTask and Sysvc. Exact creation commands are unavailable in screenshot text. Zero hits may reflect absent collection. Joins can miss starts outside the window and truncate subquery results; memory-only behavior can escape file/module telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
