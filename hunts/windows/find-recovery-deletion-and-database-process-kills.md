# Find recovery deletion and database process kills

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261119-auditteam-06` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-19 |
| Report / topic | Securelist — AuditTeam OpsAgent |
| Source | [Securelist AuditTeam](https://securelist.com/auditteam-opsagent-forced-audit/122031/) · **CVE:** n/a |
| MITRE ATT&CK | T1490, T1489, T1486 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If ransomware deletes shadow copies or terminates database processes, this telemetry may reveal it.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261119-auditteam-06
// TITLE     : Find recovery deletion and database process kills
// HYPOTHESIS: ransomware deletes shadow copies or terminates database processes
// ATT&CK    : T1490, T1489, T1486
// SOURCE    : https://securelist.com/auditteam-opsagent-forced-audit/122031/
// AUTHOR    : krlplm
// =====================================================================
// Scope to standard command-line utilities; these patterns are behavioral, not report IOCs.
#event_simpleName=ProcessRollup2 event_platform=Win
| in(field=FileName, values=["vssadmin.exe","wmic.exe","taskkill.exe"], ignoreCase=true)
// Standard guide shadow-copy commands and taskkill against databases named in the report.
| case { FileName=/^vssadmin\.exe$/i CommandLine=/delete\s+shadows/i | rule := "shadow-delete"; FileName=/^wmic\.exe$/i CommandLine=/shadowcopy\s+delete/i | rule := "shadow-delete"; FileName=/^taskkill\.exe$/i CommandLine=/(sqlservr|mysqld|mongod|redis-server|oracle|postgres)/i | rule := "database-kill"; *; }
| rule=*
// Keep individual commands for host-level burst correlation.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, TargetProcessId, rule], limit=1000)
```

## Tuning / false positives

- Backup maintenance and database administration can produce these commands; correlate multiple kills and shadow deletion on the same host.

## Validation

- Test authorized benign command-line examples and verify ProcessRollup2 collection.

## Triage / next pivots

- Review the event and host context; pivot on `aid` and Falcon process IDs to process tree, DNS, network and file activity, and logons ±1h when available.

## Notes / limitations

- The article describes the behavior but not a specific command-line implementation; API-based termination or shadow deletion is missed. T1486 is contextual, not evidence that encryption occurred.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
