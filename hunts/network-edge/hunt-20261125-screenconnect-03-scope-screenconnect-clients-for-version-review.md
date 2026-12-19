# Scope ScreenConnect clients for version review

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261125-screenconnect-03` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-25 |
| Report / topic | Pentester Club, ScreenConnect Under Attack: Critical Flaw Puts MSP Technician PCs at Risk |
| Source | [Pentester Club, ScreenConnect Under Attack: Critical Flaw Puts MSP Technician PCs at Risk](https://medium.com/@pentesterclubpvtltd/screenconnect-under-attack-critical-flaw-puts-msp-technician-pcs-at-risk-aff9af6cf7e0) · **CVE:** CVE-2026-84869 |
| MITRE ATT&CK | T1190 (analyst-mapped) |
| CVE | CVE-2026-84869 |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

A technician with an affected client may have a running ScreenConnect executable requiring inventory comparison against fixed version 26.6.5.

## Query

```cql
// HUNT-ID: CTI-20261125-screenconnect-03
// TITLE: Scope ScreenConnect clients for version review
// HYPOTHESIS: A technician with an affected client may have a running ScreenConnect executable requiring inventory comparison against fixed version 26.6.5.
// ATT&CK: T1190 (analyst-mapped)
// SOURCE: https://medium.com/@pentesterclubpvtltd/screenconnect-under-attack-critical-flaw-puts-msp-technician-pcs-at-risk-aff9af6cf7e0
// AUTHOR    : krlplm
// VERIFY FIELD: client executable naming and installed-product inventory version fields vary by deployment.
// [1] Collect candidate ScreenConnect client executions for inventory review.
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^screenconnect[^\\]{0,150}\.exe$/i
// [2] Retain observed paths and hashes per host.
| groupBy([aid, ComputerName, FileName, ImageFileName], function=[max(@timestamp, as=lastSeen), collect([SHA256HashData, CommandLine], limit=10, separator=" | ")], limit=max)
| table([aid, ComputerName, FileName, ImageFileName, SHA256HashData, CommandLine, lastSeen], limit=1000)
```

## Tuning / false positives

- This is exposure scoping, not a version comparison: join the candidates to authoritative installed-client inventory and compare numeric version components to 26.6.5; verify product identity, including technicians with no execution in the window. Review new client paths and relays against approved inventory and network logs; timestamps alone do not prove installation or sequence.

## Validation

- Run the event and platform scope without the behavioral or IOC filter and use `fieldset()` to confirm expected fields and telemetry before interpreting zero results.

## Triage / next pivots

- Pivot by `aid` and process IDs to the process tree, DNS, network and file activity, and review host logons within ±1 hour.

## Notes / limitations

- Telemetry depends on sensor platform, policy, retention and process visibility; corroborate hits with relevant application or network logs.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
