# Review unusual msiexec injection hosts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261119-auditteam-05` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-19 |
| Report / topic | Securelist — AuditTeam OpsAgent |
| Source | [Securelist AuditTeam](https://securelist.com/auditteam-opsagent-forced-audit/122031/) · **CVE:** n/a |
| MITRE ATT&CK | T1055, T1218.007 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2, NetworkConnectIP4 |
| Recommended window | 7d |
| Query cost | high |
| Hit confidence | low |

## Description

If an injected msiexec process connects to a network destination or has an unusual parent, this telemetry may reveal it.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261119-auditteam-05
// TITLE     : Review unusual msiexec injection hosts
// HYPOTHESIS: an injected msiexec process connects to a network destination or has an unusual parent
// ATT&CK    : T1055, T1218.007
// SOURCE    : https://securelist.com/auditteam-opsagent-forced-audit/122031/
// AUTHOR    : krlplm
// =====================================================================
// Find msiexec starts without common MSI operation switches.
#event_simpleName=ProcessRollup2 event_platform=Win FileName=/^msiexec\.exe$/i
| CommandLine=*
| CommandLine!=/(^|\s)[\/-](i|x|a|j|p|package|uninstall|update)(\s|"|$)/i  // Also exclude switches followed directly by a quoted path
// Left join keeps unusual-parent cases without network events; join window and cap matter.
| join(query={#event_simpleName=NetworkConnectIP4 event_platform=Win}, field=[aid, TargetProcessId], key=[aid, ContextProcessId], include=[RemoteAddressIP4, RemotePort], mode=left)
// Keep network activity or nonstandard parents; this is an analyst heuristic.
| case { RemoteAddressIP4=* | reason := "network"; ParentBaseFileName=* ParentBaseFileName!=/^(services|svchost|explorer|msiexec)\.exe$/i | reason := "unusual-parent"; *; }
| reason=*
// Present evidence, not a claim of injection.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, CommandLine, TargetProcessId, RemoteAddressIP4, RemotePort, reason], limit=1000)
```

## Tuning / false positives

- Windows Installer and management tools commonly launch msiexec with varied arguments; baseline parents and network.

## Validation

- Inspect known installer activity and confirm process-to-network linkage.

## Triage / next pivots

- Review the event and host context; pivot on `aid` and Falcon process IDs to process tree, DNS, network and file activity, and logons ±1h when available.

## Notes / limitations

- A missing switch is a heuristic, not proof of injection. Left join results can truncate; injection may use a different host.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
