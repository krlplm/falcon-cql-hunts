# Find web-server descendants reaching instance metadata

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261125-agentic-04` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-11-25 |
| Report / topic | Unit 42, Recent Trends and Tactics of Agentic AI Attacks |
| Source | [Unit 42, Recent Trends and Tactics of Agentic AI Attacks](https://unit42.paloaltonetworks.com/autonomous-ai-agent-threat-campaigns/) · **CVE:** n/a |
| MITRE ATT&CK | T1552.005, T1190 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: NetworkConnectIP4, ProcessRollup2 |
| Recommended window | 7d |
| Query cost | high |
| Hit confidence | medium |

## Description

An agentic web-shell operator may spawn a process that connects to 169.254.169.254 while attempting IMDS credential access.

## Query

```cql
// HUNT-ID: CTI-20261125-agentic-04
// TITLE: Find web-server descendants reaching instance metadata
// HYPOTHESIS: An agentic web-shell operator may spawn a process that connects to 169.254.169.254 while attempting IMDS credential access.
// ATT&CK: T1552.005, T1190 (analyst-mapped)
// SOURCE: https://unit42.paloaltonetworks.com/autonomous-ai-agent-threat-campaigns/
// AUTHOR    : krlplm
// [1] Select metadata connections.
#event_simpleName=NetworkConnectIP4 event_platform=Lin RemoteAddressIP4="169.254.169.254"
// [2] Attribute to a process and restrict to a direct web-server child.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Lin}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[FileName, CommandLine, ParentBaseFileName, ParentProcessId], mode=inner)
| ParentBaseFileName=/^(apache2|httpd|nginx|php-fpm[0-9.]*|php[0-9.]*)$/i
// [3] Inspect process and destination.
| table([@timestamp, aid, ComputerName, ContextProcessId, ParentProcessId, ParentBaseFileName, FileName, CommandLine, RemoteAddressIP4, RemotePort], limit=1000)
```

## Tuning / false positives

- Direct children only; join may truncate. IMDSv2 token acquisition requires HTTP headers or command-line evidence; connection alone cannot distinguish IMDS versions.

## Validation

- Run the event and platform scope without the behavioral or IOC filter and use `fieldset()` to confirm expected fields and telemetry before interpreting zero results.

## Triage / next pivots

- Pivot by `aid` and process IDs to the process tree, DNS, network and file activity, and review host logons within ±1 hour.

## Notes / limitations

- Telemetry depends on sensor platform, policy, retention and process visibility; corroborate hits with relevant application or network logs.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
