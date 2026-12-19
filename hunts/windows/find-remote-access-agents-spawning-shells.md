# Find remote-access agents spawning shells

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261203-adobe-update-rmm-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-03 |
| Report / topic | Cofense — Fake Adobe Update Emails Are Handing Threat Actors Remote Control of Victims’ Computers |
| Source | [Fake Adobe Update Emails Are Handing Threat Actors Remote Control of Victims’ Computers](https://cofense.com/blog/fake-adobe-update-emails-are-handing-threat-actors-remote-control-of-victims-computers) (Cofense, date not specified in source text) · **CVE:** n/a |
| MITRE ATT&CK | T1219.002, T1059.003, T1059.001 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

An installed remote-access tool may launch cmd or PowerShell when a remote operator runs commands.

## Query

```cql
// HUNT-ID: CTI-20261203-adobe-update-rmm-03
// TITLE: Find remote-access agents spawning shells
// HYPOTHESIS: An installed remote-access tool may launch cmd or PowerShell when a remote operator runs commands.
// ATT&CK: T1219.002, T1059.003, T1059.001 (analyst-mapped)
// SOURCE: https://cofense.com/blog/fake-adobe-update-emails-are-handing-threat-actors-remote-control-of-victims-computers
// AUTHOR    : krlplm
// Scope shell executions.
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(cmd|powershell|pwsh)\.exe$/i
// VERIFY FIELD: actual vendor agent basenames vary; these product-name patterns are behavioral, not IOCs.
| ParentBaseFileName=/^(ScreenConnect[^\\]{0,100}|ConnectWise[^\\]{0,100}|GoTo[^\\]{0,100}|Datto[^\\]{0,100}|FleetDeck[^\\]{0,100}|Splashtop[^\\]{0,100}|Itarian[^\\]{0,100})\.exe$/i
// Show the child for operator and deployment context.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ParentProcessId, FileName, CommandLine, TargetProcessId], limit=1000)
```

## Tuning / false positives

Allowlist sanctioned RMM by aid or host group and review support-session records.

## Validation

Compare a known authorized remote command with its observed agent basename.

## Triage / next pivots

Inspect the process tree on aid and TargetProcessId; pivot to DNS, network and file events by ContextProcessId, and review host logons ±1h.

## Notes / limitations

Vendor agent basenames† vary; a renamed agent or intermediate process is missed.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
