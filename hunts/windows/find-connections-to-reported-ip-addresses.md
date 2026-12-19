# Find connections to reported IP addresses

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261118-unit42-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-18 |
| Report / topic | Unit 42 — KUKURAT and PerfectPioneer |
| Source | [QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/) (Unit42, 2026-11) · **CVE:** n/a |
| MITRE ATT&CK | T1071.001 Web Protocols (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `NetworkConnectIP4` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If a host contacts a reported address, outbound IPv4 telemetry may record the destination.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261118-unit42-03
// TITLE     : Find connections to reported IP addresses
// HYPOTHESIS: If a host contacts a reported address, outbound IPv4 telemetry may record the destination.
// ATT&CK    : T1071.001 Web Protocols
// SOURCE    : https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/
// AUTHOR    : krlplm
// =====================================================================
// Scope outbound IPv4 connections.
#event_simpleName=NetworkConnectIP4
// Match the two reported addresses.
| in(field="RemoteAddressIP4", values=["27.254.164.212","27.254.164.209"])
// Use aid for host identity; network events may lack ComputerName.
| table([@timestamp, aid, ContextProcessId, RemoteAddressIP4, RemotePort, Protocol], limit=5000)
```

## Tuning / false positives

- Shared hosting and IP reassignment can produce benign hits; check timing and process context.

## Validation

- Check syntax in the tenant over a short window; remove the behavior or IOC filter and use `fieldset()` to verify source events and fields. Test representative positive events where authorized.

## Triage / next pivots

- Pivot on `aid` and the process IDs to the parent/child tree, DNS, network, file writes and host logons ±1 hour where applicable; investigate identity or message context for third-party logs.

## Notes / limitations

- IPv4 only; enrich aid separately to obtain host name.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
