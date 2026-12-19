# Find reported PureHVNC executable and DLL hashes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261211-purehvnc-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-11 |
| Report / topic | Nvalt and PureHVNC |
| Source | [Fortinet Nvalt and PureHVNC](https://www.fortinet.com/blog/threat-research/malicious-customer-complaints-deliver-a-new-rmm-tool-and-purehvnc-rat) (2026-12) |
| MITRE ATT&CK | T1204.002, T1105 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2, ImageHash` · **Recommended window:** 30d · **Cost:** medium · **Hit confidence:** high |
| Recommended window | 30d |
| Query cost | medium · **Hit confidence:** high |

## Description

If the reported executable runs or a reported DLL loads, Falcon may record its published SHA-256.

## Query

```cql
// HUNT-ID: CTI-20261211-purehvnc-03
// TITLE: Find reported PureHVNC executable and DLL hashes
// HYPOTHESIS: If the reported executable runs or a reported DLL loads, Falcon may record its published SHA-256.
// ATT&CK: T1204.002, T1105 (analyst-mapped)
// SOURCE: https://www.fortinet.com/blog/threat-research/malicious-customer-complaints-deliver-a-new-rmm-tool-and-purehvnc-rat
// AUTHOR    : krlplm
// Scope to relevant Falcon event types and platform.
in(field=#event_simpleName, values=["ProcessRollup2", "ImageHash"])
| event_platform=Win
// Published EXE and DLL SHA-256 values, lowercase as stored by Falcon.
| in(field=SHA256HashData, values=["281ac51ba67844adaa1288c0691879c291155ff85e3180c10e54d3334bc28a68","e4840cb02b11002f67bf6bc72b731916d57376ec435c4c62f4ac5bf7ce3078f7","c592c49c046d89dcbe40d33bea666c6ea2aeba47787be6604f704c1f27b2b86b"])
// Retain the newest matching events for analyst review.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, ImageFileName, SHA256HashData, ContextProcessId, TargetProcessId], limit=10000)
```

## Tuning / false positives

In-memory payloads may not appear as module loads.

## Validation

In Falcon, test a short window, remove the indicator filters as a telemetry control, and use `fieldset()` to verify fields; validate with a known safe test event when available.

## Triage / next pivots

Review the process tree by `aid` and process IDs, related DNS, network and file events, and host logons around the hit.

## Notes / limitations

In-memory payloads may not appear as module loads.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
