# Find Recovery OEM start commands

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261119-uat12643-07` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-19 |
| Report / topic | Cisco Talos — UAT-12643 |
| Source | [Cisco Talos UAT-12643](https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/) · **CVE:** n/a |
| MITRE ATT&CK | T1547.001 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If a command starts a payload from the Recovery OEM directory, this telemetry may reveal it.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261119-uat12643-07
// TITLE     : Find Recovery OEM start commands
// HYPOTHESIS: a command starts a payload from the Recovery OEM directory
// ATT&CK    : T1547.001
// SOURCE    : https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/
// AUTHOR    : krlplm
// =====================================================================
// Limit to command shell invocations.
#event_simpleName=ProcessRollup2 event_platform=Win FileName=/^cmd\.exe$/i
// Match the reported command structure and recovery directory.
| CommandLine=/\/c\s+start\b/i
| CommandLine=/\\Recovery\\OEM\\/i
// Show the actor and command for review.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, CommandLine, TargetProcessId], limit=1000)
```

## Tuning / false positives

- Recovery tooling may use this path; review parent and changes to reset configuration.

## Validation

- Confirm a controlled command line is visible in process telemetry.

## Triage / next pivots

- Review the event and host context; pivot on `aid` and Falcon process IDs to process tree, DNS, network and file activity, and logons ±1h when available.

## Notes / limitations

- The article also describes modified ResetConfig.xml and WinRE execution; command execution alone does not establish persistence.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
