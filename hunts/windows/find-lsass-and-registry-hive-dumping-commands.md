# Find LSASS and registry hive dumping commands

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261118-unit42-05` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-18 |
| Report / topic | Unit 42 — KUKURAT and PerfectPioneer |
| Source | [QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/) (Unit42, 2026-11) · **CVE:** n/a |
| MITRE ATT&CK | T1003.001 LSASS Memory, T1003.002 Security Account Manager (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If operators dump credentials as reported, process command lines may show comsvcs MiniDump or registry hive saves.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261118-unit42-05
// TITLE     : Find LSASS and registry hive dumping commands
// HYPOTHESIS: If operators dump credentials as reported, process command lines may show comsvcs MiniDump or registry hive saves.
// ATT&CK    : T1003.001 LSASS Memory, T1003.002 Security Account Manager
// SOURCE    : https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/
// AUTHOR    : krlplm
// =====================================================================
// Scope Windows process starts.
#event_simpleName=ProcessRollup2 event_platform=Win
// Generic command patterns based on the reported behavior.
| case {
    FileName=/^rundll32\.exe$/i CommandLine=/comsvcs(\.dll)?/i CommandLine=/(MiniDump|#\+?0*24)/i | behavior := "comsvcs dump";
    FileName=/^reg\.exe$/i CommandLine=/\s(save|export)\s/i CommandLine=/(HKLM|HKEY_LOCAL_MACHINE)\\(SAM|SYSTEM)(\s|$)/i | behavior := "hive save";
    *;
  }
// Keep matched behavior.
| behavior=*
// Preserve full command and process context for review.
| table([@timestamp, aid, ComputerName, UserName, FileName, CommandLine, ParentBaseFileName, TargetProcessId, behavior], limit=1000)
```

## Tuning / false positives

- Authorized diagnostics and backup may dump processes or hives; check account and destination.

## Validation

- Check syntax in the tenant over a short window; remove the behavior or IOC filter and use `fieldset()` to verify source events and fields. Test representative positive events where authorized.

## Triage / next pivots

- Pivot on `aid` and the process IDs to the parent/child tree, DNS, network, file writes and host logons ±1 hour where applicable; investigate identity or message context for third-party logs.

## Notes / limitations

- comsvcs command may target a process other than LSASS; resolve the PID separately. DCSync needs directory-service telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
