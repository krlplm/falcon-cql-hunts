# Find inbound remote-management connections from VPN client pools

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261219-cisco-asa-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-19 |
| Source | [Cisco's Perfect-10 Firewall Flaw Was Exploited for a Month](https://medium.com/@letvoip_13679/ciscos-perfect-10-firewall-flaw-was-exploited-for-a-month-a-plain-guide-to-checking-your-asa-and-d5f2161cbffb) (Medium, @letvoip_13679) · **CVE:** CVE-2026-131524 |
| MITRE ATT&CK | T1021.001 Remote Desktop Protocol, T1021.002 SMB/Windows Admin Shares, T1021.004 SSH (analyst-mapped) |
| CVE | CVE-2026-131524 |
| Type | behavioral |
| Platform / data source | Platform: Win, Lin, Mac · Data sources: `NetworkReceiveAcceptIP4` |
| Recommended window | Look back to November 2026 in manageable chunks |
| Query cost | medium · **Hit confidence:** low |

## Description

If an intruder uses remote VPN access to pivot after an ASA/FTD compromise, a sensor-equipped internal host may accept RDP, SMB or SSH connections from a VPN client pool.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261219-cisco-asa-01
// TITLE     : Find inbound remote-management connections from VPN client pools
// HYPOTHESIS: Internal hosts accept remote-management connections from VPN client addresses.
// ATT&CK    : T1021.001, T1021.002, T1021.004 (analyst-mapped)
// SOURCE    : https://medium.com/@letvoip_13679/ciscos-perfect-10-firewall-flaw-was-exploited-for-a-month-a-plain-guide-to-checking-your-asa-and-d5f2161cbffb
// AUTHOR    : krlplm
// =====================================================================
// Scope to accepted inbound IPv4 connections on managed internal hosts.
#event_simpleName=NetworkReceiveAcceptIP4
// Generic service ports are behavioral pivots, not report IOCs.
| in(field="LocalPort", values=["3389","445","22"])
// PLACEHOLDER: replace with the actual VPN client pool CIDR(s); it is not an IOC.
| cidr(RemoteAddressIP4, subnet=["<VPN_CLIENT_SUBNET>"])
// Keep individual connections for session and host pivots.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, RemoteAddressIP4, RemotePort, LocalAddressIP4, LocalPort, Protocol, ContextProcessId], limit=10000)
```

## Tuning / false positives

VPN users and management systems routinely access these ports. Focus on unusual source-to-destination pairs and sensitive servers; use actual VPN pools and asset inventory, and baseline before exclusions.

## Validation

Replace the placeholder with valid CIDR(s). Drop the CIDR filter for a short control and check `NetworkReceiveAcceptIP4`, address and port fields with `fieldset()`; confirm that the sensor records accepted connections on the target OS.

## Triage / next pivots

Map the source address and timestamp to VPN session and firewall logs, then inspect destination-host logons and process activity. Compare to the 18 December VPN-logon and remote-execution hunts; this query pivots on accepted connections instead.

## Notes / limitations

ASA/FTD appliances have no Falcon sensor. This is a post-compromise hypothesis, not evidence that the CVE was exploited, and the source reports no published IOCs. NAT, proxies, split tunneling or appliance-origin traffic outside the VPN pool can obscure the source; some inbound connection telemetry may be absent. Query not run in the tenant.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
