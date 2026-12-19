# Find unexpected Python startup-hook writes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261121-cairn-02` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-11-21 |
| Report / topic | AWS Security Blog — Chinese-nexus actor’s Cairn AI agents found a zero-day on their own |
| Source | [AWS Security Blog — Chinese-nexus actor’s Cairn AI agents found a zero-day on their own](https://aws.amazon.com/blogs/security/chinese-nexus-actors-cairn-ai-agents-found-a-zero-day-on-their-own/) · **CVE:** n/a |
| MITRE ATT&CK | T1546, T1190 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `NewScriptWritten, FileCreateInfo†` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If an attacker abused a file-write bug to plant a Python startup hook, sitecustomize.py will be written by a process other than a package manager.

## Query

```cql
// HUNT-ID: CTI-20261121-cairn-02
// TITLE: Find unexpected Python startup-hook writes
// HYPOTHESIS: If an attacker abused a file-write bug to plant a Python startup hook, sitecustomize.py will be written by a process other than a package manager.
// ATT&CK: T1546, T1190
// SOURCE: https://aws.amazon.com/blogs/security/chinese-nexus-actors-cairn-ai-agents-found-a-zero-day-on-their-own/
// AUTHOR    : krlplm
// Scope and filter relevant telemetry, then present investigation pivots.
// VERIFY FIELD: FileCreateInfo† and its Linux availability.
defineTable(name="writers", start=7d, query={#event_simpleName=ProcessRollup2 event_platform=Lin}, include=[aid, TargetProcessId, FileName, CommandLine, UserName, ParentBaseFileName])
| #event_simpleName=/^(NewScriptWritten|FileCreateInfo)$/ event_platform=Lin
| TargetFileName=/(^|\/)sitecustomize\.py$/i
| match(table="writers", field=[aid, ContextProcessId], column=[aid, TargetProcessId], include=[FileName, CommandLine, UserName, ParentBaseFileName], strict=false)
// Exclude identifiable package managers; retain missing attribution for investigation.
| FileName!=/^(pip[0-9.]*|apt|apt-get|dpkg|dnf|yum|rpm|conda)$/i
| CommandLine!=/\b(pip(3)?\s+install|setup\.py\s+(install|develop)|conda\s+install)\b/i
| table([@timestamp, aid, ComputerName, UserName, TargetFileName, ContextProcessId, FileName, CommandLine, ParentBaseFileName], limit=1000)
```

## Tuning / false positives

- Baseline the relevant systems, expected tools and traffic; refine exclusions by verified process and host identity.

## Validation

- Run a short-window telemetry control with filters removed and `fieldset()`; validate syntax and, where safe, a positive test in the tenant.

## Triage / next pivots

- Review the process tree by `aid` and Falcon process ID, associated DNS/network and file activity, and relevant account activity around the event.

## Notes / limitations

- Package installation via other wrappers can be benign. A new Python interpreter imports this hook only when it is on its startup path.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
