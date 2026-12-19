# Find traffic involving published scanner IPs

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261113-php2shell-gateway-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-13 |
| Report / topic | Check Point — PHP2Shell gateway attacks |
| Source | [PHP2Shell Exploitation on Check Point Gateway](https://research.checkpoint.com/2026/php2shell-exploitation-on-check-point-gateway/) · **CVE:** n/a |
| MITRE ATT&CK | T1595 Active Scanning (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win / Mac / Lin · Data sources: `NetworkConnectIP4`, `NetworkReceiveAcceptIP4` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If a monitored host communicated with the published scanners, we expect inbound-accepted or outbound connections involving their addresses.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261113-php2shell-gateway-02
// TITLE     : Find traffic involving published scanner IPs
// HYPOTHESIS: a monitored host communicated with the published scanners, we expect inbound-accepted or outbound connections involving their addresses.
// ATT&CK    : T1595 Active Scanning
// SOURCE    : https://research.checkpoint.com/2026/php2shell-exploitation-on-check-point-gateway/
// AUTHOR    : krlplm
// =====================================================================
in(field=#event_simpleName, values=["NetworkConnectIP4","NetworkReceiveAcceptIP4"]) // Include accepted inbound scanning and outbound contact.
| in(field=RemoteAddressIP4, values=["130.94.19.204","130.94.19.168"]) // Refanged scanner addresses from the reports.
| table([@timestamp, aid, ComputerName, #event_simpleName, ContextProcessId, LocalPort, RemoteAddressIP4, RemotePort], limit=1000) // Preserve stable analyst columns and bounded output.
```

## Tuning / false positives

- An unsolicited scan is not compromise. Check service exposure, timing and follow-on artifacts.

## Validation

- Run the event/platform scope alone over 1h with `| fieldset()`; confirm required fields and nonzero telemetry. Restore filters and check Falcon editor syntax, volume and any join truncation warnings. A zero result can reflect missing telemetry. No live tenant execution or positive test was performed locally.

## Triage / next pivots

- Link `aid` + `ContextProcessId` to process `aid` + `TargetProcessId`, or inspect the returned process and its parent via ParentProcessId. Pivot to DNS, network, file writes and logons on that aid ±1h; retain original artifacts for review.

## Notes / limitations

- Blocked probes and unsensored Gaia traffic need firewall/flow logs. Outbound matches warrant investigation but do not establish the scanner acted as C2.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
