# Find connections to Talos delivery infrastructure

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261119-uat12643-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-19 |
| Report / topic | Cisco Talos — UAT-12643 |
| Source | [Cisco Talos UAT-12643](https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/) · **CVE:** n/a |
| MITRE ATT&CK | T1105, T1071.001 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: NetworkConnectIP4 |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If a host connects to the reported delivery IP, this telemetry may reveal it.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261119-uat12643-02
// TITLE     : Find connections to Talos delivery infrastructure
// HYPOTHESIS: a host connects to the reported delivery IP
// ATT&CK    : T1105, T1071.001
// SOURCE    : https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/
// AUTHOR    : krlplm
// =====================================================================
// Match the reported IP on any port; 8000 was the Flask delivery service.
#event_simpleName=NetworkConnectIP4 RemoteAddressIP4="41.216.188.11"
// Network events are keyed by aid; do not require ComputerName.
| table([@timestamp, aid, ContextProcessId, RemoteAddressIP4, RemotePort], limit=1000)
```

## Tuning / false positives

- Investigate unexpected connections; an IP can change ownership.

## Validation

- Confirm NetworkConnectIP4 coverage and pivot by aid plus ContextProcessId.

## Triage / next pivots

- Review the event and host context; pivot on `aid` and Falcon process IDs to process tree, DNS, network and file activity, and logons ±1h when available.

## Notes / limitations

- Port 8000 is context, not a filter.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
