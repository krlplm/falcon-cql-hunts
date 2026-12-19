# Find connections involving reported infrastructure

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261201-cyberav3ngers-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-01 |
| Report / topic | Unit 42 — The Evolution of CyberAv3ngers Water and Wastewater Systems Targeting |
| Source | [The Evolution of CyberAv3ngers Water and Wastewater Systems Targeting](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) (Unit 42, 2026-11-30) · **CVE:** n/a |
| MITRE ATT&CK | T0846 Remote System Discovery (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win, Mac, Lin · Data sources: `#event_simpleName=NetworkConnectIP4`, `NetworkReceiveAcceptIP4` |
| Recommended window | 30d or available historical retention |
| Query cost | medium |
| Hit confidence | medium |

## Description

If TGR-STA-1128 infrastructure contacted a sensor-covered endpoint or an endpoint connected to it, a network event will contain one of the report's infrastructure IPs as its remote address.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261201-cyberav3ngers-01
// TITLE     : Find connections involving reported infrastructure
// HYPOTHESIS: Reported actor IPs appear as remote peers in endpoint network events.
// ATT&CK    : T0846
// SOURCE    : https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope to outbound connections and inbound accepted connections.
in(field=#event_simpleName, values=["NetworkConnectIP4","NetworkReceiveAcceptIP4"])
// [2] Match the report's individual IP indicators, refanged; not entire subnets.
| in(field="RemoteAddressIP4", values=["185.82.73.161","185.82.73.162","185.82.73.164","185.82.73.165","185.82.73.167","185.82.73.168","185.82.73.170","185.82.73.171","185.82.73.175","175.110.121.39","175.110.121.41","175.110.121.42","175.110.121.107","175.110.121.108","88.80.150.199","88.80.150.200","88.80.150.202","141.11.164.153","185.225.17.225","193.187.148.113","194.5.212.153","135.136.1.133","5.252.179.25"])
// [3] Preserve direction through the event name and retain process and port pivots.
| table([@timestamp, aid, ComputerName, #event_simpleName, LocalAddressIP4, LocalPort, RemoteAddressIP4, RemotePort, Protocol, ContextProcessId], limit=1000)
```

## Tuning / false positives

- IP ownership can change and infrastructure can be shared; compare event time and connection context with the report before attribution.

## Validation

- In Falcon, run the event-only control and `fieldset()`; test an available known network event and check for truncation. The query has not been run in a tenant.

## Triage / next pivots

- Pivot on `aid` and `ContextProcessId` to `ProcessRollup2` `TargetProcessId`, then inspect network events, process ancestry and logons around the event.

## Notes / limitations

- Accepted events do not capture rejected probes; NAT, sensor coverage and retention can hide peers. A hit does not establish compromise.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
