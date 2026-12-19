# Sweep Aokigahara C2

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261024-aokigahara-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-24 |
| Report / topic | Check Point — Aokigahara |
| Source | [Infostealer riding the AI Train](https://research.checkpoint.com/2026/infostealer-riding-the-ai-train/) (2026-10-23) · **CVE:** n/a |
| MITRE ATT&CK | T1071.001 Web Protocols (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `DnsRequest, NetworkConnectIP4` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If Aokigahara communicates, DNS or network may match published C2.

## Query

```cql
// HUNT-ID: CTI-20261024-aokigahara-01
// TITLE: Sweep Aokigahara C2
// HYPOTHESIS: If Aokigahara communicates, DNS or network may match published C2.
// ATT&CK: T1071.001
// SOURCE: https://research.checkpoint.com/2026/infostealer-riding-the-ai-train/
// AUTHOR    : krlplm
#event_simpleName=/^(DnsRequest|NetworkConnectIP4)$/ event_platform=Win // Scope egress.
| case { // Separate literal IOC types.
 DomainName=/^(dfwioeiofwr\.info|gate\.dfwioeiofwr\.info|dobeqnesmot\.cc|hjazfioe\.surf|kkeyyou\.cc|neihite\.cc|somelitersofblood\.pw)\.?$/i | ioc := "DNS";
 RemoteAddressIP4="2.26.252.48" RemotePort="8080" | ioc := "IP:port";
 *;
}
| ioc=* // Keep matches only.
| table([@timestamp, aid, ComputerName, ContextProcessId, ioc, DomainName, RemoteAddressIP4, RemotePort], limit=500) // Preserve attribution.
```

## Tuning / false positives

- Shared/reused infrastructure needs context.

## Validation

- Drop narrowing filters; check event controls and `fieldset()` over 1h in Falcon.

## Triage / next pivots

- Resolve process; inspect credential exposure and file writes.

## Notes / limitations

- Source hashes are SHA-1; no SHA-256 substitution.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
