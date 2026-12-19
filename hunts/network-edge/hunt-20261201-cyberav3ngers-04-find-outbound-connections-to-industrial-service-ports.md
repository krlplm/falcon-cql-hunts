# Find outbound connections to industrial service ports

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261201-cyberav3ngers-04` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-01 |
| Report / topic | Unit 42 — The Evolution of CyberAv3ngers Water and Wastewater Systems Targeting |
| Source | [The Evolution of CyberAv3ngers Water and Wastewater Systems Targeting](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) (Unit 42, 2026-11-30) · **CVE:** n/a |
| MITRE ATT&CK | T0846 Remote System Discovery (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win, Mac, Lin · Data sources: `#event_simpleName=NetworkConnectIP4` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If an unexpected endpoint probes or accesses industrial services like those used in TGR-STA-1128's campaign, its outbound network events may target ports 44818, 102, 4840, 9600 or 502.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261201-cyberav3ngers-04
// TITLE     : Find outbound connections to industrial service ports
// HYPOTHESIS: An unexpected endpoint connects to ports associated with industrial services.
// ATT&CK    : T0846
// SOURCE    : https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope to outbound IPv4 connection telemetry.
#event_simpleName=NetworkConnectIP4
// [2] Behavioral port baseline; 502 is a generic Modbus port, not a report IOC.
| in(field="RemotePort", values=["44818","102","4840","9600","502"])
// [3] Retain host ID, destination and process context for inventory comparison.
| table([@timestamp, aid, ComputerName, LocalAddressIP4, LocalPort, RemoteAddressIP4, RemotePort, Protocol, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Compare `aid` to the approved engineering-host inventory and baseline destinations before excluding known hosts. Authorized engineering, monitoring and unrelated services on these ports are expected.

## Validation

- Run the event-only control with `fieldset()` and compare a known authorized industrial connection with network telemetry. The query has not been run in a tenant.

## Triage / next pivots

- Pivot from `aid` and `ContextProcessId` to `ProcessRollup2`, compare host role and destinations against inventory, and inspect industrial network logs for protocol and operations.

## Notes / limitations

- Ports alone do not establish protocol, intent, CIP commands or control manipulation. This is an inventory baseline; it can include engineering hosts until an analyst compares `aid` with inventory. Unsensored devices and IPv6 are not covered.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
