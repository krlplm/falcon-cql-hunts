# Find connections to ValleyRAT infrastructure

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261216-silverfox-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-16 |
| Report / topic | Securelist — Tracking Silver Fox in Belarus: from messenger phishing to ValleyRAT |
| Source | [Tracking Silver Fox in Belarus: from messenger phishing to ValleyRAT](https://securelist.com/tr/valleyrat-targets-belarus/122281/) (Securelist, date not stated in source) · **CVE:** n/a |
| MITRE ATT&CK | T1105 Ingress Tool Transfer; T1095 Non-Application Layer Protocol (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=NetworkConnectIP4` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If the reported Silver Fox chain downloads its initial payload or ValleyRAT communicates with its C2, an endpoint may connect to one of the four reported IP addresses.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261216-silverfox-01
// TITLE     : Find connections to ValleyRAT infrastructure
// HYPOTHESIS: If the reported Silver Fox chain downloads its initial payload or ValleyRAT communicates with its C2, an endpoint may connect to one of the four reported IP addresses.
// ATT&CK    : T1105 Ingress Tool Transfer; T1095 Non-Application Layer Protocol (analyst-mapped)
// SOURCE    : https://securelist.com/tr/valleyrat-targets-belarus/122281/
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope Windows outbound IPv4 connections.
#event_simpleName=NetworkConnectIP4 event_platform=Win
// [2] Match the report's delivery and ValleyRAT C2 addresses.
| in(field="RemoteAddressIP4", values=["82.23.246.75","137.220.155.23","134.122.130.202","134.122.128.145"])
// [3] Keep recent connections and enrich the tenant.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, RemoteAddressIP4, RemotePort, LocalAddressIP4, LocalPort, Protocol, ContextProcessId], limit=10000)
```

## Tuning / false positives

- Infrastructure can be shared or reassigned; examine time, process and destination port, including the reported 8088.

## Validation

- In Falcon, run the event-type/platform scope alone over 1h and check `fieldset()` for the referenced fields; then test the full query and compare a known matching event if available.

## Triage / next pivots

- Pivot on `aid` and the process ID to the process tree; inspect DNS, network connections, file writes and logons around the event. For network or DNS events use `ContextProcessId` = `TargetProcessId` on the same `aid`.

## Notes / limitations

- This IP sweep does not prove ValleyRAT execution, DLL side-loading or Silver Fox attribution. Sensor coverage and field population vary; zero results do not establish absence.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
