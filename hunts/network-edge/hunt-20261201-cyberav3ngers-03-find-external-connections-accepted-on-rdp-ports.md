# Find external connections accepted on RDP ports

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261201-cyberav3ngers-03` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-01 |
| Report / topic | Unit 42 — The Evolution of CyberAv3ngers Water and Wastewater Systems Targeting |
| Source | [The Evolution of CyberAv3ngers Water and Wastewater Systems Targeting](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) (Unit 42, 2026-11-30) · **CVE:** n/a |
| MITRE ATT&CK | T1021.001 Remote Desktop Protocol; T1133 External Remote Services (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=NetworkReceiveAcceptIP4` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If an external system reaches a sensor-covered host on standard RDP or the report's observed alternate RDP port, an inbound accepted connection will record that source and local port.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261201-cyberav3ngers-03
// TITLE     : Find external connections accepted on RDP ports
// HYPOTHESIS: An external peer connects to a host on a standard or observed alternate RDP port.
// ATT&CK    : T1021.001, T1133
// SOURCE    : https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope to accepted IPv4 connections on Windows hosts.
#event_simpleName=NetworkReceiveAcceptIP4 event_platform=Win
// [2] The alternate port was observed on actor infrastructure; tune for local RDP configuration.
| in(field="LocalPort", values=["3389","43589"])
// [3] Require a peer before excluding private and common non-public ranges.
| RemoteAddressIP4=*
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8","169.254.0.0/16","0.0.0.0/8","100.64.0.0/10","224.0.0.0/4","240.0.0.0/4"])
// [4] Preserve peer, listener and process information for follow-up.
| table([@timestamp, aid, ComputerName, LocalAddressIP4, LocalPort, RemoteAddressIP4, RemotePort, Protocol, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Approved remote access, scanners, proxies and NAT can generate hits. Scope to OT assets by `aid` and add locally configured RDP ports; the excluded ranges are not an exhaustive public-IP classification.

## Validation

- Run the event-only control and `fieldset()`; confirm an authorized test connection to a monitored RDP listener is recorded. The query has not been run in a tenant.

## Triage / next pivots

- Check firewall and gateway logs for the original source, correlate `UserLogon` type 10 and investigate processes and logons on the host around the connection.

## Notes / limitations

- An accepted TCP connection does not prove RDP protocol, successful authentication or malicious activity. Other non-standard ports need local configuration; IPv6, blocked probes and unsensored PLCs are outside this query.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
