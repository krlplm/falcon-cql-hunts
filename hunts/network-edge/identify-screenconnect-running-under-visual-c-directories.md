# Identify ScreenConnect running under Visual C++ directories

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261229-unit42-rmm-03` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-29 |
| Source | [Abuse With RMMs: The Needle in a Haystack](https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/) (Unit 42, 28 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1036.005 Match Legitimate Resource Name or Location, T1543.003 Windows Service (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 14d |
| Query cost | medium · **Hit confidence:** high |

## Description

The rogue MSI may start ScreenConnect.ClientService.exe beneath a Microsoft Visual C++ version directory, even without a visible service creation command.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261229-unit42-rmm-03
// TITLE     : Identify ScreenConnect running under Visual C++ directories
// HYPOTHESIS: The rogue MSI may start ScreenConnect.ClientService.exe beneath a Microsoft Visual C++ version directory, even without a visible service creation command.
// ATT&CK    : T1036.005, T1543.003
// SOURCE    : https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/
// AUTHOR    : krlplm
// =====================================================================
// [1] Use ProcessRollup2 to retain event-level evidence.
#event_simpleName=ProcessRollup2 event_platform=Win
// [2] Inspect the service binary itself regardless of which installer registered it.
| FileName=/^ScreenConnect[.]ClientService[.]exe$/i
// [3] Constrain to the four masquerade directories in Table 2.
| regex(regex="[^A-Za-z0-9]Program Files [(]x86[)][^A-Za-z0-9]Microsoft Visual C[+][+] 20(15|17|19|22)[^A-Za-z0-9]ScreenConnect[.]ClientService[.]exe$", field=ImageFileName, flags="i")
// [4] Retain the first matching start per sensor in the selected window.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win
    // Use the same binary and directory constraints for the baseline.
    | FileName=/^ScreenConnect[.]ClientService[.]exe$/i
    // Match the same path even if the drive mapping changes.
    | regex(regex="[^A-Za-z0-9]Program Files [(]x86[)][^A-Za-z0-9]Microsoft Visual C[+][+] 20(15|17|19|22)[^A-Za-z0-9]ScreenConnect[.]ClientService[.]exe$", field=ImageFileName, flags="i")
    // Only the lookup collapses starts.
    | groupBy([cid, aid], function=min(@timestamp, as=firstStart), limit=max)}, field=[cid, aid], include=[firstStart], mode=inner)
// [5] Preserve the full process row at first sighting.
| startOffset := @timestamp - firstStart
// [6] Keep only events at the minimum timestamp.
| startOffset=0
// Keep the newest 10,000 matches and format UTC time for cross-log comparison.
// Retain events without tenant names and display CommandLine with the pivot fields.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, CommandLine, FileName, ImageFileName, ParentBaseFileName, SHA256HashData, MD5HashData, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

- Check managed service provider deployments against the exact directory and approved relay.

## Validation

- Remove [4]–[6] for a known client. Compare the earliest matching start manually after restoring the join and offset filters.

## Triage / next pivots

- Inspect the relay in the command line, version-like service names and PowerShell children. Protect any session keys in exports.

## Notes / limitations

- First seen applies to this path in the search window. A process start cannot establish installation time or signature stuffing.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
