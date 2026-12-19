# Find Lattice persistence artifacts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261211-lattice-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-11 |
| Report / topic | Lattice loader |
| Source | [Malwarebytes Lattice](https://www.malwarebytes.com/blog/threat-intel/2026/12/lattice-loader-uses-deno-to-deliver-rats-to-windows-pcs) (2026-12) |
| MITRE ATT&CK | T1547.001, T1059 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` · **Recommended window:** 30d · **Cost:** medium · **Hit confidence:** high |
| Recommended window | 30d |
| Query cost | medium · **Hit confidence:** high |

## Description

If the analyzed Deno wrapper persists, BrokerHost.exe may execute from Programs Device Service.

## Query

```cql
// HUNT-ID: CTI-20261211-lattice-02
// TITLE: Find Lattice persistence artifacts
// HYPOTHESIS: If the analyzed Deno wrapper persists, BrokerHost.exe may execute from Programs Device Service.
// ATT&CK: T1547.001, T1059 (analyst-mapped)
// SOURCE: https://www.malwarebytes.com/blog/threat-intel/2026/12/lattice-loader-uses-deno-to-deliver-rats-to-windows-pcs
// AUTHOR    : krlplm
// Scope to relevant Falcon event types and platform.
#event_simpleName=ProcessRollup2 event_platform=Win
// Source-specific dropped executable path, independent of its original Deno runtime name.
| regex(regex="Programs[^A-Za-z0-9]Device Service[^A-Za-z0-9]BrokerHost[.]exe$", field=ImageFileName, flags="i")
// Retain the newest matching events for analyst review.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, CommandLine, FileName, ImageFileName, ParentBaseFileName, SHA256HashData, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

This sample-specific path may change; investigate the Startup VBS and process tree.

## Validation

In Falcon, test a short window, remove the indicator filters as a telemetry control, and use `fieldset()` to verify fields; validate with a known safe test event when available.

## Triage / next pivots

Review the process tree by `aid` and process IDs, related DNS, network and file events, and host logons around the hit.

## Notes / limitations

This sample-specific path may change; investigate the Startup VBS and process tree.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
