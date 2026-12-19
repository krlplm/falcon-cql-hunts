# Find credential-dump commands

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261103-cyberstrikeai-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-03 |
| Report / topic | Kaspersky Securelist — CyberStrikeAI in the wild: the use of AI in real-world attacks on organizations |
| Source | [CyberStrikeAI in the wild: the use of AI in real-world attacks on organizations](https://securelist.com/tr/cyberstrikeai-attacks/121715/) (Kaspersky Securelist, date not stated in source text) · **CVE:** n/a |
| MITRE ATT&CK | T1003.001 LSASS Memory, T1003.002 Security Account Manager (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If credential dumping occurred as described, we expect PID-based comsvcs MiniDump or sensitive registry hive saves.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261103-cyberstrikeai-04
// TITLE     : Find credential-dump commands
// HYPOTHESIS: If credential dumping occurred as described, we expect PID-based comsvcs MiniDump or sensitive registry hive saves.
// ATT&CK    : T1003.001 LSASS Memory, T1003.002 Security Account Manager
// SOURCE    : https://securelist.com/tr/cyberstrikeai-attacks/121715/
// AUTHOR    : krlplm
// =====================================================================
// Scope credential-access process executions
#event_simpleName=ProcessRollup2 event_platform=Win
| in(field=FileName, values=["rundll32.exe","reg.exe"], ignoreCase=true) // Narrow before expensive command regexes
| case { // Do not require the string lsass: the report uses a numeric PID
    FileName=/^rundll32\.exe$/i CommandLine=/comsvcs\.dll[",\s]+MiniDump\s+\d+\s+/i | hit := "pid-minidump";
    FileName=/^reg\.exe$/i CommandLine=/\bsave\s+"?HKLM\\(SAM|SYSTEM|SECURITY)([\s"\\]|$)/i | hit := "hive-save";
    *;
}
| hit=* // Retain either credential-dumping method
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000) // Retain process-tree evidence
```

## Tuning / false positives

- Support memory dumps and authorized backup hive exports can match; establish authorization and inspect output handling.

## Validation

- Offline review only; Falcon execution and positive tests remain pending. Run the event/platform scope alone over 1h and append `| fieldset()` to confirm referenced fields and telemetry. Restore filters, check editor syntax and verify an authorized known-positive event before operational use.

## Triage / next pivots

- Pivot on aid plus TargetProcessId (execution), or ContextProcessId (other events) to ProcessRollup2.TargetProcessId. Inspect parents/children, DNS/network, file writes and logons ±1h. Never use OS PID as a durable join key.

## Notes / limitations

- A numeric PID does not prove LSASS was targeted. Resolve it using time-bounded RawProcessId evidence on the same aid, never a durable PID join. SYSTEM/SECURITY saves also support LSA Secrets investigation (T1003.004, analyst-mapped).

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
