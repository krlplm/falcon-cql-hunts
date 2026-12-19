# Find recovery inhibition — generic ransomware coverage

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261103-storm-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-03 |
| Report / topic | Check Point — Storm Ransomware Is Scaling Fast and Selling an AI Powered Image |
| Source | [Storm Ransomware Is Scaling Fast and Selling an AI Powered Image](https://blog.checkpoint.com/exposure-management/storm-ransomware-is-scaling-fast-and-selling-an-ai-powered-image/) (Check Point, date not stated in source text) · **CVE:** n/a |
| MITRE ATT&CK | T1490 Inhibit System Recovery (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If generic ransomware preparation inhibited recovery, we expect shadow-copy deletion or backup/recovery disabling commands.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261103-storm-01
// TITLE     : Find recovery inhibition — generic ransomware coverage
// HYPOTHESIS: If generic ransomware preparation inhibited recovery, we expect shadow-copy deletion or backup/recovery disabling commands.
// ATT&CK    : T1490 Inhibit System Recovery
// SOURCE    : https://blog.checkpoint.com/exposure-management/storm-ransomware-is-scaling-fast-and-selling-an-ai-powered-image/
// AUTHOR    : krlplm
// =====================================================================
// Generic behavioral coverage: Storm supplies no concrete command TTPs or IOCs
#event_simpleName=ProcessRollup2 event_platform=Win
| in(field=FileName, values=["vssadmin.exe","wmic.exe","bcdedit.exe","wbadmin.exe"], ignoreCase=true) // Generic utilities, not Storm IOCs
| case { // Require destructive or recovery-disabling arguments
    FileName=/^vssadmin\.exe$/i CommandLine=/delete\s+shadows/i | hit := "shadow-delete";
    FileName=/^wmic\.exe$/i CommandLine=/shadowcopy\s+delete/i | hit := "wmi-shadow-delete";
    FileName=/^bcdedit\.exe$/i CommandLine=/(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)/i | hit := "recovery-disable";
    FileName=/^wbadmin\.exe$/i CommandLine=/delete\s+(catalog|systemstatebackup)/i | hit := "backup-delete";
    *;
}
| hit=* // Discard unrelated utility invocations
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000) // Retain process-tree evidence
```

## Tuning / false positives

- Backup maintenance and troubleshooting can match; review maintenance window, parent image and account.

## Validation

- Offline review only; Falcon execution and positive tests remain pending. Run the event/platform scope alone over 1h and append `| fieldset()` to confirm referenced fields and telemetry. Restore filters, check editor syntax and verify an authorized known-positive event before operational use.

## Triage / next pivots

- Pivot on aid plus TargetProcessId (execution), or ContextProcessId (other events) to ProcessRollup2.TargetProcessId. Inspect parents/children, DNS/network, file writes and logons ±1h. Never use OS PID as a durable join key.

## Notes / limitations

- Generic behavioral coverage only, not a Storm signature or observed Storm technique. Windows endpoint telemetry does not cover the advertised Linux/ESXi/NAS lockers.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
