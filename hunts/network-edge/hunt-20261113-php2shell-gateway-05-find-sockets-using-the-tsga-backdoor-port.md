# Find sockets using the TSGA backdoor port

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261113-php2shell-gateway-05` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-13 |
| Report / topic | Check Point — PHP2Shell gateway attacks |
| Source | [PHP2Shell Exploitation on Check Point Gateway](https://research.checkpoint.com/2026/php2shell-exploitation-on-check-point-gateway/) · **CVE:** n/a |
| MITRE ATT&CK | T1571 Non-Standard Port (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `NetworkListenIP4`, `NetworkConnectIP4`, `NetworkReceiveAcceptIP4` |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If TSGA-like backdoor transport is active on a monitored host, we expect TCP listeners or connections using port 11072.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261113-php2shell-gateway-05
// TITLE     : Find sockets using the TSGA backdoor port
// HYPOTHESIS: TSGA-like backdoor transport is active on a monitored host, we expect TCP listeners or connections using port 11072.
// ATT&CK    : T1571 Non-Standard Port
// SOURCE    : https://research.checkpoint.com/2026/php2shell-exploitation-on-check-point-gateway/
// AUTHOR    : krlplm
// =====================================================================
in(field=#event_simpleName, values=["NetworkListenIP4","NetworkConnectIP4","NetworkReceiveAcceptIP4"]) // Cover passive listening and both connection perspectives.
| event_platform=Lin // Scope the implant platform.
| Protocol=6 // The documented transport is TCP; check listener field population.
| (LocalPort=11072 OR RemotePort=11072) // Local port covers listener/inbound; remote port covers clients.
| table([@timestamp, aid, ComputerName, #event_simpleName, ContextProcessId, LocalPort, RemoteAddressIP4, RemotePort, LocalAddressIP4], limit=1000) // Preserve stable analyst columns and bounded output.
```

## Tuning / false positives

- Inventory legitimate port owners and bind addresses; verify the process image and hash.

## Validation

- Run the event/platform scope alone over 1h with `| fieldset()`; confirm required fields and nonzero telemetry. Restore filters and check Falcon editor syntax, volume and any join truncation warnings. A zero result can reflect missing telemetry. No live tenant execution or positive test was performed locally.

## Triage / next pivots

- Link `aid` + `ContextProcessId` to process `aid` + `TargetProcessId`, or inspect the returned process and its parent via ParentProcessId. Pivot to DNS, network, file writes and logons on that aid ±1h; retain original artifacts for review.

## Notes / limitations

- Check Protocol on NetworkListenIP4 with fieldset(); if absent, run that event separately without Protocol. A port match does not prove encrypted C2. TSProxy SOCKS-style behavior maps to T1090.001 Internal Proxy and T1572 Protocol Tunneling, but this port query independently establishes neither. Gaia coverage is often absent.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
