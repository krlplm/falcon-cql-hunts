# Find OpsAgent file artifacts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261119-auditteam-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-19 |
| Report / topic | Securelist — AuditTeam OpsAgent |
| Source | [Securelist AuditTeam](https://securelist.com/auditteam-opsagent-forced-audit/122031/) · **CVE:** n/a |
| MITRE ATT&CK | T1543.003, T1562.001 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: file writes and ProcessRollup2 |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If reported OpsAgent file artifacts are written or executed, this telemetry may reveal it.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261119-auditteam-03
// TITLE     : Find OpsAgent file artifacts
// HYPOTHESIS: reported OpsAgent file artifacts are written or executed
// ATT&CK    : T1543.003, T1562.001
// SOURCE    : https://securelist.com/auditteam-opsagent-forced-audit/122031/
// AUTHOR    : krlplm
// =====================================================================
// TELEMETRY: file writes are policy and extension dependent; FileCreateInfo is less certain.
// VERIFY FIELD: FileCreateInfo event and TargetFileName
in(field=#event_simpleName, values=["FileCreateInfo","NewExecutableWritten","PeFileWritten","NewScriptWritten","ProcessRollup2"])
// syscache.dat can occur in module or temporary paths, so its basename is deliberately broad.
| case { TargetFileName=/\\syscache\.dat$/i | ioc := "syscache"; ImageFileName=/\\syscache\.dat$/i | ioc := "syscache-image"; TargetFileName=/\\Users\\Public\\kv_dbg\.log$/i | ioc := "driver-log"; TargetFileName=/\\Windows\\(System32|Sysnative)\\drivers\\kvcore\.sys$/i | ioc := "driver"; ImageFileName=/\\Windows\\(System32|Sysnative)\\drivers\\kvcore\.sys$/i | ioc := "driver-image"; *; }
| ioc=*
// Present the artifact and process context.
| table([@timestamp, aid, ComputerName, #event_simpleName, TargetFileName, ImageFileName, ContextProcessId, TargetProcessId, ioc], limit=1000)
```

## Tuning / false positives

- The syscache.dat basename is generic; check its directory and surrounding activity.

## Validation

- Verify generic file creation events and inspect known file writes.

## Triage / next pivots

- Review the event and host context; pivot on `aid` and Falcon process IDs to process tree, DNS, network and file activity, and logons ±1h when available.

## Notes / limitations

- Module and TempPath locations are variable. Driver files are not normally process images; use driver-load and service telemetry too.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
