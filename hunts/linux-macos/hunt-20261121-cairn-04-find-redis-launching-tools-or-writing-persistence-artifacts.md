# Find Redis launching tools or writing persistence artifacts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261121-cairn-04` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-11-21 |
| Report / topic | AWS Security Blog — Chinese-nexus actor’s Cairn AI agents found a zero-day on their own |
| Source | [AWS Security Blog — Chinese-nexus actor’s Cairn AI agents found a zero-day on their own](https://aws.amazon.com/blogs/security/chinese-nexus-actors-cairn-ai-agents-found-a-zero-day-on-their-own/) · **CVE:** n/a |
| MITRE ATT&CK | T1190, T1505 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2, NewExecutableWritten, NewScriptWritten, FileCreateInfo†` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If an exposed Redis was exploited (replication module load, config-file writes), redis-server will spawn shells/download tools or write .so modules, authorized_keys or cron files.

## Query

```cql
// HUNT-ID: CTI-20261121-cairn-04
// TITLE: Find Redis launching tools or writing persistence artifacts
// HYPOTHESIS: If an exposed Redis was exploited (replication module load, config-file writes), redis-server will spawn shells/download tools or write .so modules, authorized_keys or cron files.
// ATT&CK: T1190, T1505
// SOURCE: https://aws.amazon.com/blogs/security/chinese-nexus-actors-cairn-ai-agents-found-a-zero-day-on-their-own/
// AUTHOR    : krlplm
// Scope and filter relevant telemetry, then present investigation pivots.
// VERIFY FIELD: FileCreateInfo† on Linux.
defineTable(name="redis", start=7d, query={#event_simpleName=ProcessRollup2 event_platform=Lin FileName=/^redis-server$/i}, include=[aid, TargetProcessId, CommandLine, UserName])
| #event_simpleName=/^(ProcessRollup2|NewExecutableWritten|NewScriptWritten|FileCreateInfo)$/ event_platform=Lin
| case {
    #event_simpleName=ProcessRollup2 FileName=/^(sh|bash|dash|zsh|ksh|curl|wget|nc|ncat|socat)$/i | redisPID := ParentProcessId | signal := "child";
    TargetFileName=/(\.so|\/authorized_keys|\/cron(tabs?)?\/[^\/]+)$/i | redisPID := ContextProcessId | signal := "write";
    *;
  }
| signal=*
| match(table="redis", field=[aid, redisPID], column=[aid, TargetProcessId], include=[UserName], strict=true)
| table([@timestamp, aid, ComputerName, UserName, signal, FileName, TargetFileName, redisPID], limit=1000)
```

## Tuning / false positives

- Baseline the relevant systems, expected tools and traffic; refine exclusions by verified process and host identity.

## Validation

- Run a short-window telemetry control with filters removed and `fieldset()`; validate syntax and, where safe, a positive test in the tenant.

## Triage / next pivots

- Review the process tree by `aid` and Falcon process ID, associated DNS/network and file activity, and relevant account activity around the event.

## Notes / limitations

- Redis module and config abuse may not create these files or direct children. File telemetry may be incomplete.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
