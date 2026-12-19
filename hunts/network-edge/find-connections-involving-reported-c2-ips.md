# Find connections involving reported C2 IPs

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261111-ghostframe-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-11 |
| Report / topic | Recorded Future Insikt — GhostFrame and TAG-218 |
| Source | [GhostFrame: A New ESXi Implant Linked to Settra Ransomware](https://www.recordedfuture.com/blog/ghostframe-esxi-implant-settra-ransomware) (Recorded Future Insikt; publication date unstated in source text) · **CVE:** CVE-2026-0257 (VPN context only; GhostFrame requires existing root access) |
| MITRE ATT&CK | T1095 Non-Application Layer Protocol (analyst-mapped) |
| CVE | CVE-2026-0257 |
| Type | IOC-based |
| Platform / data source | Platform: Win \| Mac \| Lin · Data sources: `NetworkConnectIP4`, `NetworkReceiveAcceptIP4` |
| Recommended window | 30d in chunks |
| Query cost | low |
| Hit confidence | medium |

## Description

If a covered host communicates with reported TAG-218 infrastructure, we expect a connection involving one of the three remote IPs.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261111-ghostframe-01
// TITLE     : Find connections involving reported C2 IPs
// HYPOTHESIS: If a covered host communicates with reported TAG-218 infrastructure, we expect a connection involving one of the three remote IPs.
// ATT&CK    : T1095
// SOURCE    : https://www.recordedfuture.com/blog/ghostframe-esxi-implant-settra-ransomware
// AUTHOR    : krlplm
// =====================================================================
// Cover supported outbound and inbound events without uncertain direction fields.
#event_simpleName=/^(NetworkConnectIP4|NetworkReceiveAcceptIP4)$/
// Match only the source IPs, refanged, with no port restriction.
| in(field=RemoteAddressIP4, values=["193.5.65.114","45.158.196.81","45.158.196.141"])
// Preserve aid even when ComputerName is unpopulated on network events.
| table([@timestamp, aid, ComputerName, #event_simpleName, RemoteAddressIP4, RemotePort, LocalAddressIP4, LocalPort, Protocol, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Verify IP ownership at event time and authorized analysis traffic; any host exclusions must use aid.

## Validation

- Not executed against Falcon. Test syntax over 1h in Advanced Event Search. Remove behavioral/IOC filters, keep event/platform scope, and append `| fieldset()` to confirm telemetry and fields. Validate a known positive and a negative control before operational use.

## Triage / next pivots

- Resolve execution by aid+TargetProcessId, or other events by aid+ContextProcessId, to ProcessRollup2. Review the process tree, DNS/network activity, file writes and host logons ±1h. For a child execution, resolve its parent by aid+ParentProcessId.

## Notes / limitations

- 193.5.65.114 is reported MeshCentral C2; the other two are GhostFrame C2. An inbound hit identifies the peer, not proof of C2. Resolve empty ComputerName through verified tenant inventory. ESXi itself is not sensor-covered.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
