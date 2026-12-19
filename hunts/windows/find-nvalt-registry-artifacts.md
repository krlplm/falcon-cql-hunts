# Find Nvalt registry artifacts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261211-purehvnc-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-11 |
| Report / topic | Nvalt and PureHVNC |
| Source | [Fortinet Nvalt and PureHVNC](https://www.fortinet.com/blog/threat-research/malicious-customer-complaints-deliver-a-new-rmm-tool-and-purehvnc-rat) (2026-12) |
| MITRE ATT&CK | T1547.001, T1112 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `AsepValueUpdate, RegGenericValueUpdate` · **Recommended window:** 30d · **Cost:** medium · **Hit confidence:** medium |
| Recommended window | 30d |
| Query cost | medium · **Hit confidence:** medium |

## Description

If Nvalt establishes configuration or Run-key persistence, a registry value update may reference Nvalt or its DrivePdfWindows directory.

## Query

```cql
// HUNT-ID: CTI-20261211-purehvnc-02
// TITLE: Find Nvalt registry artifacts
// HYPOTHESIS: If Nvalt establishes configuration or Run-key persistence, a registry value update may reference Nvalt or its DrivePdfWindows directory.
// ATT&CK: T1547.001, T1112 (analyst-mapped)
// SOURCE: https://www.fortinet.com/blog/threat-research/malicious-customer-complaints-deliver-a-new-rmm-tool-and-purehvnc-rat
// AUTHOR    : krlplm
// Scope to relevant Falcon event types and platform.
in(field=#event_simpleName, values=["AsepValueUpdate", "RegGenericValueUpdate"])
| event_platform=Win
// Nvalt configuration key or its reported launch directory in Run value data.
| case {
    RegObjectName=/Nvalt([^.A-Za-z0-9]|$)/i | artifact := "Nvalt key";
    RegObjectName=/CurrentVersion[^A-Za-z0-9]Run$/i RegStringValue=/DrivePdfWindows/i | artifact := "Run value";
    *;
  }
| artifact=*
// Retain the newest matching events for analyst review.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, RegObjectName, RegValueName, RegStringValue, ContextProcessId, artifact], limit=10000)
```

## Tuning / false positives

Registry collection varies by policy; legitimate software can use similar names.

## Validation

In Falcon, test a short window, remove the indicator filters as a telemetry control, and use `fieldset()` to verify fields; validate with a known safe test event when available.

## Triage / next pivots

Review the process tree by `aid` and process IDs, related DNS, network and file events, and host logons around the hit.

## Notes / limitations

Registry collection varies by policy; legitimate software can use similar names.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
