# Find root Python shell or public network activity

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261121-cairn-03` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-11-21 |
| Report / topic | AWS Security Blog — Chinese-nexus actor’s Cairn AI agents found a zero-day on their own |
| Source | [AWS Security Blog — Chinese-nexus actor’s Cairn AI agents found a zero-day on their own](https://aws.amazon.com/blogs/security/chinese-nexus-actors-cairn-ai-agents-found-a-zero-day-on-their-own/) · **CVE:** n/a |
| MITRE ATT&CK | T1059.006, T1059.004 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2, NetworkConnectIP4` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If a planted Python payload gave a reverse shell, Python running as root on Linux will spawn a shell or connect to a public IP.

## Query

```cql
// HUNT-ID: CTI-20261121-cairn-03
// TITLE: Find root Python shell or public network activity
// HYPOTHESIS: If a planted Python payload gave a reverse shell, Python running as root on Linux will spawn a shell or connect to a public IP.
// ATT&CK: T1059.006, T1059.004
// SOURCE: https://aws.amazon.com/blogs/security/chinese-nexus-actors-cairn-ai-agents-found-a-zero-day-on-their-own/
// AUTHOR    : krlplm
// Scope and filter relevant telemetry, then present investigation pivots.
defineTable(name="root_python", start=7d, query={#event_simpleName=ProcessRollup2 event_platform=Lin FileName=/^python[0-9.]*$/i UserName=/^root$/i}, include=[aid, TargetProcessId, UserName, CommandLine])
| #event_simpleName=/^(ProcessRollup2|NetworkConnectIP4)$/ event_platform=Lin
| case {
    #event_simpleName=ProcessRollup2 FileName=/^(sh|bash|dash|zsh|ksh)$/i | pythonPID := ParentProcessId | kind := "shell child";
    // Review fix: actually exclude private/special ranges on network rows (title says public).
    #event_simpleName=NetworkConnectIP4 RemoteAddressIP4=* | !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8"]) | pythonPID := ContextProcessId | kind := "network";
    *;
  }
| kind=*
| match(table="root_python", field=[aid, pythonPID], column=[aid, TargetProcessId], include=[UserName, CommandLine], strict=true)
// Private addresses are excluded only on network rows; shell rows lack RemoteAddressIP4.
| table([@timestamp, aid, ComputerName, UserName, kind, pythonPID, FileName, CommandLine, RemoteAddressIP4, RemotePort], limit=1000)
```

## Tuning / false positives

- Baseline the relevant systems, expected tools and traffic; refine exclusions by verified process and host identity.

## Validation

- Run a short-window telemetry control with filters removed and `fieldset()`; validate syntax and, where safe, a positive test in the tenant.

## Triage / next pivots

- Review the process tree by `aid` and Falcon process ID, associated DNS/network and file activity, and relevant account activity around the event.

## Notes / limitations

- Network rows include private addresses and require public-address filtering during triage. Root identification depends on UserName being populated.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
