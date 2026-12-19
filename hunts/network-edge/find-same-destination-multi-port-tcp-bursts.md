# Find same-destination multi-port TCP bursts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261111-ghostframe-03` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-11 |
| Report / topic | Recorded Future Insikt — GhostFrame and TAG-218 |
| Source | [GhostFrame: A New ESXi Implant Linked to Settra Ransomware](https://www.recordedfuture.com/blog/ghostframe-esxi-implant-settra-ransomware) (Recorded Future Insikt; publication date unstated in source text) · **CVE:** CVE-2026-0257 (VPN context only; GhostFrame requires existing root access) |
| MITRE ATT&CK | T1571 Non-Standard Port, T1095 Non-Application Layer Protocol (analyst-mapped) |
| CVE | CVE-2026-0257 |
| Type | Behavioral |
| Platform / data source | Platform: Win \| Mac \| Lin · Data sources: `NetworkConnectIP4` |
| Recommended window | 24h initially, then 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If a covered host uses GhostFrame-style C2 port racing, we expect at least four reported TCP ports to the same remote IP in one minute.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261111-ghostframe-03
// TITLE     : Find same-destination multi-port TCP bursts
// HYPOTHESIS: If a covered host uses GhostFrame-style C2 port racing, we expect at least four reported TCP ports to the same remote IP in one minute.
// ATT&CK    : T1571, T1095
// SOURCE    : https://www.recordedfuture.com/blog/ghostframe-esxi-implant-settra-ransomware
// AUTHOR    : krlplm
// =====================================================================
// Outbound TCP behavior, deliberately independent of known IP IOCs.
#event_simpleName=NetworkConnectIP4 Protocol="6"
// Restrict to report-derived ports; numeric in() values are strings.
| in(field=RemotePort, values=["53","2222","3389","4444","8443","9443"])
// Avoid bucket series limits with a manual one-minute window.
| minute := @timestamp - (@timestamp % 60000)
// Count distinct ports per host and destination; port and PID must not be keys.
| groupBy([aid, RemoteAddressIP4, minute], function=[count(RemotePort, distinct=true, as=ports), count(as=connections), min(@timestamp, as=firstSeen), max(@timestamp, as=lastSeen), collect([RemotePort, ContextProcessId, ComputerName], limit=20, separator=" | ")], limit=max)
// Repeated connections to a single port cannot meet this threshold.
| test(ports >= 4)
// Render the bucket start for comparison with firewall evidence.
| minuteUTC := formatTime("%Y-%m-%d %H:%M:%S", field=minute, timezone="UTC")
// aid remains the host identity; names are optional collected context.
| table([aid, ComputerName, RemoteAddressIP4, minuteUTC, ports, connections, firstSeen, lastSeen, RemotePort, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Scanners and connectivity diagnostics may match. Raise the threshold to six for precision; exclude only reviewed scanner aids. Test four ports to one destination as a positive and four separate destinations as a negative.

## Validation

- Not executed against Falcon. Test syntax over 1h in Advanced Event Search. Remove behavioral/IOC filters, keep event/platform scope, and append `| fieldset()` to confirm telemetry and fields. Validate a known positive and a negative control before operational use.

## Triage / next pivots

- Resolve execution by aid+TargetProcessId, or other events by aid+ContextProcessId, to ProcessRollup2. Review the process tree, DNS/network activity, file writes and host logons ±1h. For a child execution, resolve its parent by aid+ParentProcessId.

## Notes / limitations

- Minute boundaries split bursts; rerun with a 30-second offset if needed. This approximation does not prove simultaneous SYNs, first-success selection or 5–12-second retries. Endpoint telemetry may omit failed attempts; firewall/SYN logs provide better coverage, including ESXi.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
