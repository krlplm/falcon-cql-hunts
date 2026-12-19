# Find recovery-inhibition commands

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261105-hyflock-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-05 |
| Report / topic | HYFLOCK Ransomware Evolves with New Builds and Encryption Weaknesses |
| Source | [HYFLOCK Ransomware Evolves with New Builds and Encryption Weaknesses](https://blog.checkpoint.com/security/hyflock-ransomware-evolves-with-new-builds-and-encryption-weaknesses/) (Check Point, 2026-11-04) · **CVE:** n/a |
| MITRE ATT&CK | T1490 Inhibit System Recovery (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If ransomware inhibits recovery through common Windows utilities, process arguments may expose deletion or recovery-disable operations.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261105-hyflock-01
// TITLE     : Find recovery-inhibition commands
// HYPOTHESIS: If ransomware inhibits recovery through common Windows utilities, process arguments may expose deletion or recovery-disable operations.
// ATT&CK    : T1490 Inhibit System Recovery (analyst-mapped)
// SOURCE    : https://blog.checkpoint.com/security/hyflock-ransomware-evolves-with-new-builds-and-encryption-weaknesses/
// AUTHOR    : krlplm
// =====================================================================
// Generic recovery-inhibition template; the blog does not publish exact commands.
#event_simpleName=ProcessRollup2 event_platform=Win
| in(field=FileName, values=["vssadmin.exe","wmic.exe","bcdedit.exe","wbadmin.exe"], ignoreCase=true) // Restrict to recovery-control utilities.
| case {
    FileName=/^vssadmin\.exe$/i CommandLine=/delete\s+shadows/i | behavior := "delete VSS shadows";
    FileName=/^wmic\.exe$/i CommandLine=/shadowcopy\s+delete/i | behavior := "delete WMIC shadow copies";
    FileName=/^bcdedit\.exe$/i CommandLine=/recoveryenabled\s+no/i | behavior := "disable boot recovery";
    FileName=/^wbadmin\.exe$/i CommandLine=/delete\s+(catalog|systemstatebackup|backup)/i | behavior := "delete backup recovery data";
    *;
  } // Tag generic implementations of the reported recovery interference.
| behavior=* // Keep destructive recovery-control arguments only.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ParentProcessId, FileName, CommandLine, behavior], limit=1000) // Investigate the initiating binary.
```

## Tuning / false positives

- Backup retention and disaster-recovery maintenance may run these commands. Validate parent image, account and maintenance timing.

## Validation

- Not tenant-tested. Run the event/platform scope alone over 1h, then `fieldset()` to verify fields; restore filters incrementally. Check editor errors and truncation warnings. Confirm a known positive in an authorized lab or retained telemetry.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs: execution `TargetProcessId`, child `ParentProcessId`, and file/DNS/network `ContextProcessId`. Review the process tree, file writes, network destinations and logons ±1h.

## Notes / limitations

- Check Point confirms attempts to interfere with recovery but supplies no command IOCs. These are guide-derived behavioral implementations requested for hunting, not claims that each command was observed in HYFLOCK.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
