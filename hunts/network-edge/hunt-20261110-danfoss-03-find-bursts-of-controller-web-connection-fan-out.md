# Find bursts of controller web connection fan-out

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261110-danfoss-03` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-10 |
| Report / topic | Sekoia — The Cold Chain on Fire : Unpatched Danfoss controllers exploited |
| Source | [The Cold Chain on Fire : Unpatched Danfoss controllers exploited](https://www.sekoia.com/blog/the-cold-chain-on-fire-unpatched-danfoss-controllers-exploited) (Sekoia, 2026-11-10) · **CVE:** CVE-2025-41450 (possible, unconfirmed use); non-public rename-user flaw has no supplied CVE |
| MITRE ATT&CK | T1046 Network Service Discovery; T1595 Active Scanning (analyst-mapped) |
| CVE | CVE-2025-41450 |
| Type | Behavioral |
| Platform / data source | Platform: Win \| Mac \| Lin · Data sources: `NetworkConnectIP4` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If one endpoint scans or automates access across controllers, we expect many connections to several inventoried controller IPs in five minutes.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261110-danfoss-03
// TITLE     : Find bursts of controller web connection fan-out
// HYPOTHESIS: If one endpoint scans or automates access across controllers, we expect many connections to several inventoried controller IPs in five minutes.
// ATT&CK    : T1046 Network Service Discovery; T1595 Active Scanning
// SOURCE    : https://www.sekoia.com/blog/the-cold-chain-on-fire-unpatched-danfoss-controllers-exploited
// AUTHOR    : krlplm
// =====================================================================
// Endpoint vantage on controller web access.
#event_simpleName=NetworkConnectIP4
// Generic behavioral web ports, not report IOCs; add inventory-confirmed management ports.
| in(field="RemotePort", values=["80","443"])
// REQUIRED: replace with actual controller IPv4 inventory; no controller addresses were supplied.
| in(field="RemoteAddressIP4", values=["<CONTROLLER_IPV4_1>","<CONTROLLER_IPV4_2>"])
// Fixed five-minute buckets avoid chart-series caps.
| windowStart := @timestamp - (@timestamp % 300000)
// Group on aid so multi-process automation is retained; names remain optional evidence.
| groupBy([aid, windowStart], function=[count(as=connections), count(RemoteAddressIP4, distinct=true, as=controllers), collect([ComputerName, ContextProcessId, RemoteAddressIP4], limit=20, separator=" | ")], limit=max)
// Starting connection threshold; this does not count HTTP requests.
| connections >= 100
// Separate comparison stage for controller diversity.
| controllers >= 5
// Show the bucket in the team's timezone.
| windowUTC := formatTime("%Y-%m-%d %H:%M:%S", field=windowStart, timezone="UTC")
// Stable, bounded result columns.
| table([aid, ComputerName, windowUTC, connections, controllers, ContextProcessId, RemoteAddressIP4], limit=500)
```

## Tuning / false positives

- Tune 100 connections/5 controllers per five minutes to estate size. Monitoring, scans and maintenance automation are expected hits; exclude approved aids only after review.

## Validation

- Remove both thresholds and compare counts with known maintenance traffic. Run the event/platform scope alone and inspect `fieldset()` to confirm fields. Validate syntax over 1h in Falcon; no live validation was performed offline.

## Triage / next pivots

- Resolve the host by `aid`; pivot `aid` + `ContextProcessId` to ProcessRollup2 `TargetProcessId` for file/network hits. For process hits, resolve `ParentProcessId` to the parent's `TargetProcessId` on the same aid. Inspect descendants, DNS, file activity and logons ±1h.

## Notes / limitations

- ComputerName is optional display context on network events; it is never required, grouped on or used for allowlisting. Resolve missing names through aid inventory. Falcon does not run on these controllers; endpoint connections cannot establish authentication or configuration changes. This is a scanning/mass-access proxy, not high-rate HTTP or mass-reconfiguration proof. Keep-alive and sensor suppression reduce counts. T1046 fits internal discovery; T1595 fits pre-compromise reconnaissance. Fixed buckets split bursts.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
