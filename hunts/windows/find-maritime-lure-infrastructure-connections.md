# Find maritime lure infrastructure connections

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261217-maritime-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-17 |
| Source | [AhnLab, December 2026](https://asec.ahnlab.com/en/97144/) · **CVE:** n/a |
| MITRE ATT&CK | T1566.001 Spearphishing Attachment, T1105 Ingress Tool Transfer, T1071.001 Web Protocols (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=NetworkConnectIP4` |
| Recommended window | 30d |
| Query cost | low · **Hit confidence:** medium |

## Description

If the shipping-document lure retrieves its scripts or Remcos connects to its reported server, the endpoint may connect to one of the reported IP and port pairs.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261217-maritime-01
// TITLE     : Find maritime lure infrastructure connections
// HYPOTHESIS: If the shipping-document lure retrieves its scripts or Remcos connects to its reported server, the endpoint may connect to one of the reported IP and port pairs.
// ATT&CK    : T1566.001 Spearphishing Attachment, T1105 Ingress Tool Transfer, T1071.001 Web Protocols (analyst-mapped)
// SOURCE    : https://asec.ahnlab.com/en/97144/
// AUTHOR    : krlplm
// =====================================================================
// Scope and filters
#event_simpleName=NetworkConnectIP4 event_platform=Win
// Source: script-download server over HTTP or reported Remcos C2.
| ((RemoteAddressIP4="204.44.93.81" RemotePort=80) OR (RemoteAddressIP4="45.141.148.72" RemotePort=14641))
// Preserve event fields for triage and cap returned rows.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, RemoteAddressIP4, RemotePort, LocalAddressIP4, LocalPort, Protocol, ContextProcessId], limit=10000)
```

## Tuning / false positives

IP addresses may be shared or reassigned. Pivot by aid and ContextProcessId to the originating process and review Excel, HTA and PowerShell ancestry; HTTP path and payload contents need proxy or other telemetry.

## Validation

In Falcon, remove the hunt filters while retaining the event and platform scope; confirm telemetry exists and use `fieldset()` to check fields. Test a safe representative event where authorized.

## Triage / next pivots

Pivot on `aid` and the process ID to the process tree, related network/DNS events and relevant application or email logs around the event.

## Notes / limitations

Sensor coverage and field population vary by OS and policy; verify in the Falcon Event Data Dictionary. This query has not been executed in your tenant.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
