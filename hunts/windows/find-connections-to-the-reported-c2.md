# Find connections to the reported C2

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261127-softwareok-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-27 |
| Report / topic | ASEC — Software Supply Chain Attack via the Official SoftwareOK Website: Tampering with Q-Dir and DesktopOK Installation Files |
| Source | [Software Supply Chain Attack via the Official SoftwareOK Website: Tampering with Q-Dir and DesktopOK Installation Files](https://asec.ahnlab.com/en/96827/) (ASEC, 2026-11-26) · **CVE:** n/a |
| MITRE ATT&CK | T1571 Non-Standard Port (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: NetworkConnectIP4 |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | high |

## Description

If the Python RAT contacted its reported C2, outbound telemetry may show 8.210.69.51 on port 9876.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261127-softwareok-03
// TITLE     : Find connections to the reported C2
// HYPOTHESIS: If the Python RAT contacted its reported C2, outbound telemetry may show 8.210.69.51 on port 9876.
// ATT&CK    : T1571 Non-Standard Port
// SOURCE    : https://asec.ahnlab.com/en/96827/
// AUTHOR    : krlplm
// =====================================================================
// Scope outbound IPv4 connections to the reported endpoint.
#event_simpleName=NetworkConnectIP4 event_platform=Win RemoteAddressIP4="8.210.69.51" RemotePort=9876
// Present process context; ComputerName may be absent on network events.
| table([@timestamp, aid, ComputerName, RemoteAddressIP4, RemotePort, LocalAddressIP4, LocalPort, Protocol, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Consider shared infrastructure, scanning, and authorized testing.

## Validation

- Paste into Falcon over 1h and check syntax; remove the identifying filters to confirm event coverage. Remove IP and port filters and verify connection fields. These queries were not run against a Falcon tenant.

## Triage / next pivots

- Pivot on `aid` and process IDs to the process tree, DNS, connections and file writes; inspect host logons around the event (±1h).

## Notes / limitations

- An IP can be reused; a connection event alone does not prove successful C2.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
