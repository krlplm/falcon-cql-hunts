# Find private management-interface fan-out

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261107-refrigeration-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-07 |
| Report / topic | Unit 42 — Turning Up the Heat: Inside the Attacks on Europe’s Refrigeration System |
| Source | [Turning Up the Heat: Inside the Attacks on Europe’s Refrigeration System](https://unit42.paloaltonetworks.com/europes-refrigeration-systems-attacks/) (Unit 42, 2026-11-06) · **CVE:** n/a |
| MITRE ATT&CK | T1046 Network Service Discovery (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win / Mac / Lin · Data sources: `#event_simpleName=NetworkConnectIP4`; sensor coverage required. |
| Recommended window | 7d; start at 24h |
| Query cost | medium |
| Hit confidence | low |

## Description

If an enterprise host probes controller management interfaces, we expect rapid outbound connections to multiple private destinations on administrative ports.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261107-refrigeration-01
// TITLE     : Find private management-interface fan-out
// HYPOTHESIS: If an enterprise host probes controller management interfaces, we expect rapid outbound connections to multiple private destinations on administrative ports.
// ATT&CK    : T1046 Network Service Discovery (analyst-mapped)
// SOURCE    : https://unit42.paloaltonetworks.com/europes-refrigeration-systems-attacks/
// AUTHOR    : krlplm
// =====================================================================
// Scope endpoint network telemetry; no host-name requirement on network events.
#event_simpleName=NetworkConnectIP4
// Generic administrative ports are behavioral, not report IOCs or proof of an OT device.
| in(field=RemotePort, values=["22","80","443","3389","8080","8443"])
// Generic private ranges are behavioral; narrow to verified local OT segments before operational use.
| cidr(RemoteAddressIP4, subnet=["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"])
// Bound rapid fan-out to ten minutes.
| win := @timestamp - (@timestamp % 600000)
// Retain sensor and process keys without depending on ComputerName.
| groupBy([aid, ContextProcessId, win], function=[count(RemoteAddressIP4, distinct=true, as=targets), count(as=connections), collect([RemoteAddressIP4, RemotePort], limit=20, separator=" | ")], limit=max)
// Analyst-selected threshold; tune against legitimate management traffic.
| targets >= 5
// Stable output supports inventory and process pivots.
| table([aid, ContextProcessId, win, targets, connections, RemoteAddressIP4, RemotePort], limit=500)
```

## Tuning / false positives

- Scope destinations to verified OT segments and exclude approved jump hosts by aid after reviewing maintenance. Tune five targets per ten minutes.

## Validation

- Pending console validation: paste into Advanced Event Search over 1h and check for editor errors. For a telemetry control, keep only the event/platform scope and replace remaining stages with `| fieldset()`; confirm every referenced field. Remove behavioral/IOC and threshold filters to establish baseline volume, then restore them. Compare an existing authorized example where available; do not test against live OT equipment. Check runtime and truncation warnings before expanding the window.

## Triage / next pivots

- Resolve host by aid. Retrieve original events for any aggregated bucket, then pivot ProcessRollup2 on aid + TargetProcessId (ContextProcessId for network hits); inspect the parent through ParentProcessId. Review DNS, network and file writes via aid + ContextProcessId and host logons ±1h. Compare verified controller inventory, management change tickets and controller audit logs.

## Notes / limitations

- Private space does not establish OT identity. Single-controller access is missed. This is a discovery lead, not proof of T1190 exploitation, T1048 exfiltration or a defrost command.
- // TELEMETRY: Event collection and field population vary by OS, sensor and policy; zero results can indicate missing telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
