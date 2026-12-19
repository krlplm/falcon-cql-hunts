# Find ScreenConnect spawning reported batch files

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261125-screenconnect-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-25 |
| Report / topic | Pentester Club, ScreenConnect Under Attack: Critical Flaw Puts MSP Technician PCs at Risk |
| Source | [Pentester Club, ScreenConnect Under Attack: Critical Flaw Puts MSP Technician PCs at Risk](https://medium.com/@pentesterclubpvtltd/screenconnect-under-attack-critical-flaw-puts-msp-technician-pcs-at-risk-aff9af6cf7e0) · **CVE:** CVE-2026-84869 |
| MITRE ATT&CK | T1204.002, T1059.003 (analyst-mapped) |
| CVE | CVE-2026-84869 |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

A guest-pushed update.bat or update_<8 hex>.bat may be executed by cmd.exe as a direct child of the technician’s ScreenConnect client.

## Query

```cql
// HUNT-ID: CTI-20261125-screenconnect-01
// TITLE: Find ScreenConnect spawning reported batch files
// HYPOTHESIS: A guest-pushed update.bat or update_<8 hex>.bat may be executed by cmd.exe as a direct child of the technician’s ScreenConnect client.
// ATT&CK: T1204.002, T1059.003 (analyst-mapped)
// SOURCE: https://medium.com/@pentesterclubpvtltd/screenconnect-under-attack-critical-flaw-puts-msp-technician-pcs-at-risk-aff9af6cf7e0
// AUTHOR    : krlplm
// VERIFY FIELD: ScreenConnect client executable naming varies by deployment; validate ParentBaseFileName locally.
// [1] Identify a ScreenConnect parent and batch-executing cmd child.
#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^screenconnect[^\\]{0,150}\.exe$/i
| FileName=/^cmd\.exe$/i
| CommandLine=/(^|[\\\/\s" ])update(_[0-9a-f]{8})?\.bat(["\s]|$)/i
// [2] Return the tree identifiers for follow-up.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ParentProcessId, FileName, CommandLine, TargetProcessId], limit=1000)
```

## Tuning / false positives

- VERIFY FIELD: client process name is deployment-dependent and is not specified in the article. Direct-child logic misses intermediaries; benign update batches exist.

## Validation

- Run the event and platform scope without the behavioral or IOC filter and use `fieldset()` to confirm expected fields and telemetry before interpreting zero results.

## Triage / next pivots

- Pivot by `aid` and process IDs to the process tree, DNS, network and file activity, and review host logons within ±1 hour.

## Notes / limitations

- Telemetry depends on sensor platform, policy, retention and process visibility; corroborate hits with relevant application or network logs.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
