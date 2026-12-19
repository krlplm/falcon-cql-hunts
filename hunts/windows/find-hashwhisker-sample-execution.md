# Find HashWhisker sample execution

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261217-hashwhisker-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-17 |
| Source | [Recorded Future, 2026](https://www.recordedfuture.com/research/hashwhisker-windows-rat-analysis) · **CVE:** n/a |
| MITRE ATT&CK | T1106 Native API, T1027.007 Dynamic API Resolution, T1071.001 Web Protocols |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=ProcessRollup2` |
| Recommended window | 30d |
| Query cost | low · **Hit confidence:** high |

## Description

If the analyzed HashWhisker settings.exe sample executes, its reported SHA-256 may appear in a process event.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261217-hashwhisker-01
// TITLE     : Find HashWhisker sample execution
// HYPOTHESIS: If the analyzed HashWhisker settings.exe sample executes, its reported SHA-256 may appear in a process event.
// ATT&CK    : T1106 Native API, T1027.007 Dynamic API Resolution, T1071.001 Web Protocols
// SOURCE    : https://www.recordedfuture.com/research/hashwhisker-windows-rat-analysis
// AUTHOR    : krlplm
// =====================================================================
// Scope and filters
#event_simpleName=ProcessRollup2 event_platform=Win
// Reported SHA-256 of the recovered sample; hashes miss modified builds.
| SHA256HashData="fd03cd69a821f19b82f76f6f52cc2f3d13ec9714a6cf5699009644e74934c2cc"
// Preserve event fields for triage and cap returned rows.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, ParentBaseFileName, FileName, ImageFileName, CommandLine, SHA256HashData, MD5HashData, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

Confirm hash and process tree; the recovered sample had placeholder configuration and its deployment is unconfirmed. The reported 38.60.203.112:443 was seen only in sandbox runs and may be reassigned.

## Validation

In Falcon, remove the hunt filters while retaining the event and platform scope; confirm telemetry exists and use `fieldset()` to check fields. Test a safe representative event where authorized.

## Triage / next pivots

Pivot on `aid` and the process ID to the process tree, related network/DNS events and relevant application or email logs around the event.

## Notes / limitations

Sensor coverage and field population vary by OS and policy; verify in the Falcon Event Data Dictionary. This query has not been executed in your tenant.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
