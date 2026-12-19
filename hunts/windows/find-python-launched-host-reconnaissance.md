# Find Python-launched host reconnaissance

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261204-softwareok-05` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-04 |
| Report / topic | Microsoft Threat Intelligence — Unpacking the SoftwareOK attack chain |
| Source | [Microsoft Threat Intelligence — Unpacking the SoftwareOK attack chain](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) (Microsoft Threat Intelligence, published 2 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1059.003 Windows Command Shell; T1082 System Information Discovery; T1016 Network Configuration Discovery; T1033 System Owner/User Discovery |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If the DeviceSync agent performs the reported reconnaissance, Python will launch cmd.exe containing ver, whoami /groups or ipconfig /all.

## Query

```cql
// HUNT-ID: CTI-20261204-softwareok-05
// TITLE: Find Python-launched host reconnaissance
// HYPOTHESIS: If the DeviceSync agent performs the reported reconnaissance, Python will launch cmd.exe containing ver, whoami /groups or ipconfig /all.
// ATT&CK: T1059.003 Windows Command Shell; T1082 System Information Discovery; T1016 Network Configuration Discovery; T1033 System Owner/User Discovery
// SOURCE: https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
// AUTHOR    : krlplm
#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^pythonw?\.exe$/i
| FileName=/^cmd\.exe$/i
// Generic reconnaissance patterns are behavioral, not report IOCs.
| CommandLine=/(\bver\b|whoami\s+\/groups|ipconfig\s+\/all)/i
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ParentProcessId, FileName, CommandLine, TargetProcessId], limit=1000)
```

## Tuning / false positives

Python automation can legitimately run these commands; pivot to the parent image path and neighboring activity.

## Validation

Check event availability and parser mappings with `fieldset()`; remove the most restrictive predicate to confirm baseline telemetry.

## Triage / next pivots

Review matching raw events, actor or process lineage, and related authentication, file and network activity around the hit.

## Notes / limitations

A matching event is a lead, not proof of exploitation; collection, retention, process attribution and parser coverage vary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
