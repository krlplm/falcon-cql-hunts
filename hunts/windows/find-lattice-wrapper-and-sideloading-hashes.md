# Find Lattice wrapper and sideloading hashes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261211-lattice-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-11 |
| Report / topic | Lattice loader |
| Source | [Malwarebytes Lattice](https://www.malwarebytes.com/blog/threat-intel/2026/12/lattice-loader-uses-deno-to-deliver-rats-to-windows-pcs) (2026-12) |
| MITRE ATT&CK | T1059, T1574.001 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2, ImageHash` · **Recommended window:** 30d · **Cost:** medium · **Hit confidence:** high |
| Recommended window | 30d |
| Query cost | medium · **Hit confidence:** high |

## Description

If a published Lattice wrapper executes or its sideloaded DLL loads, Falcon may record its MD5.

## Query

```cql
// HUNT-ID: CTI-20261211-lattice-01
// TITLE: Find Lattice wrapper and sideloading hashes
// HYPOTHESIS: If a published Lattice wrapper executes or its sideloaded DLL loads, Falcon may record its MD5.
// ATT&CK: T1059, T1574.001 (analyst-mapped)
// SOURCE: https://www.malwarebytes.com/blog/threat-intel/2026/12/lattice-loader-uses-deno-to-deliver-rats-to-windows-pcs
// AUTHOR    : krlplm
// Scope to relevant Falcon event types and platform.
in(field=#event_simpleName, values=["ProcessRollup2", "ImageHash"])
| event_platform=Win
// Source labels these values MD5, not SHA-256.
| in(field=MD5HashData, values=["3a15badd0295f2d8217cf123dda6a8fb","0847db6658aa8a5a4a7493f75a5a83fc","71608a79f51b7e93bcd818b713db236e","c4e4ba3b882211ed6fd3bddfe86caed7","ae69dab74fa773597a49fa1258add8d2","0b3095be52d0636ccbe2079bea3ef7f4"])
// Retain the newest matching events for analyst review.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, ImageFileName, MD5HashData, ContextProcessId, TargetProcessId], limit=10000)
```

## Tuning / false positives

Compiled Deno wrappers need not run as deno.exe; hash changes evade this sweep.

## Validation

In Falcon, test a short window, remove the indicator filters as a telemetry control, and use `fieldset()` to verify fields; validate with a known safe test event when available.

## Triage / next pivots

Review the process tree by `aid` and process IDs, related DNS, network and file events, and host logons around the hit.

## Notes / limitations

Compiled Deno wrappers need not run as deno.exe; hash changes evade this sweep.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
