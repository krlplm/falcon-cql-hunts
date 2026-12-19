# Find KKKD plugin worker execution

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261204-softwareok-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-04 |
| Report / topic | Microsoft Threat Intelligence — Unpacking the SoftwareOK attack chain |
| Source | [Microsoft Threat Intelligence — Unpacking the SoftwareOK attack chain](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) (Microsoft Threat Intelligence, published 2 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1559 Inter-Process Communication; T1059.003 Windows Command Shell |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If the reported native backdoor runs its plugins, process telemetry may contain a KKKD.PluginHost name, master#plugin-1009 argument or __KKKD_PUBIP__ marker.

## Query

```cql
// HUNT-ID: CTI-20261204-softwareok-04
// TITLE: Find KKKD plugin worker execution
// HYPOTHESIS: If the reported native backdoor runs its plugins, process telemetry may contain a KKKD.PluginHost name, master#plugin-1009 argument or __KKKD_PUBIP__ marker.
// ATT&CK: T1559 Inter-Process Communication; T1059.003 Windows Command Shell
// SOURCE: https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
// AUTHOR    : krlplm
#event_simpleName=ProcessRollup2 event_platform=Win
// Reported process-name prefix and command markers.
| (FileName=/^KKKD\.PluginHost.{0,100}$/i OR CommandLine=/(master#plugin-1009|__KKKD_PUBIP__)/i)
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

Inspect the parent process and associated named-pipe events; worker names can vary.

## Validation

Check event availability and parser mappings with `fieldset()`; remove the most restrictive predicate to confirm baseline telemetry.

## Triage / next pivots

Review matching raw events, actor or process lineage, and related authentication, file and network activity around the hit.

## Notes / limitations

A matching event is a lead, not proof of exploitation; collection, retention, process attribution and parser coverage vary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
