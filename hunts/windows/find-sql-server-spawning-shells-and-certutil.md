# Find SQL Server spawning shells and certutil

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261103-cyberstrikeai-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-03 |
| Report / topic | Kaspersky Securelist — CyberStrikeAI in the wild: the use of AI in real-world attacks on organizations |
| Source | [CyberStrikeAI in the wild: the use of AI in real-world attacks on organizations](https://securelist.com/tr/cyberstrikeai-attacks/121715/) (Kaspersky Securelist, date not stated in source text) · **CVE:** n/a |
| MITRE ATT&CK | T1190 Exploit Public-Facing Application, T1059.001 PowerShell, T1505.001 SQL Stored Procedures (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If SQL Server executed attacker commands, we expect sqlservr.exe spawning cmd, PowerShell or certutil.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261103-cyberstrikeai-03
// TITLE     : Find SQL Server spawning shells and certutil
// HYPOTHESIS: If SQL Server executed attacker commands, we expect sqlservr.exe spawning cmd, PowerShell or certutil.
// ATT&CK    : T1190 Exploit Public-Facing Application, T1059.001 PowerShell, T1505.001 SQL Stored Procedures
// SOURCE    : https://securelist.com/tr/cyberstrikeai-attacks/121715/
// AUTHOR    : krlplm
// =====================================================================
// Scope SQL Server child-process execution
#event_simpleName=ProcessRollup2 event_platform=Win
| in(field=ParentBaseFileName, values=["sqlservr.exe"], ignoreCase=true) // Restrict to reported execution context
| in(field=FileName, values=["cmd.exe","powershell.exe","pwsh.exe","certutil.exe"], ignoreCase=true) // Behavioral interpreter/utility list, not file IOCs
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000) // Retain process-tree evidence
```

## Tuning / false positives

- Approved SQL administration and xp_cmdshell automation can match; baseline account, command and parent image path.

## Validation

- Offline review only; Falcon execution and positive tests remain pending. Run the event/platform scope alone over 1h and append `| fieldset()` to confirm referenced fields and telemetry. Restore filters, check editor syntax and verify an authorized known-positive event before operational use.

## Triage / next pivots

- Pivot on aid plus TargetProcessId (execution), or ContextProcessId (other events) to ProcessRollup2.TargetProcessId. Inspect parents/children, DNS/network, file writes and logons ±1h. Never use OS PID as a durable join key.

## Notes / limitations

- This identifies execution context. T1190 and T1505.001 are investigation hypotheses, not proof of exploitation or stored-procedure persistence; inspect SQL audit/configuration logs. cmd also supports T1059.003 (analyst-mapped).

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
