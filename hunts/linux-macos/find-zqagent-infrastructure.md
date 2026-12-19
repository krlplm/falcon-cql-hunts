# Find ZQAgent infrastructure

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261124-zqagent-02` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-11-24 |
| Report / topic | NVISO Labs — ARTEX leads to persistent ZQAgent backdoor |
| Source | [ARTEX leads to persistent ZQAgent backdoor](https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/) (NVISO Labs, 2026-11-23) · **CVE:** n/a |
| MITRE ATT&CK | T1071 Application Layer Protocol (source-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Lin · Data sources: `DnsRequest`, `NetworkConnectIP4` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | high |

## Description

If a host contacted the reported ZQAgent infrastructure, DNS or outbound connection telemetry may show bloonspace.com or 37.122.150.15.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261124-zqagent-02
// TITLE     : Find ZQAgent infrastructure
// HYPOTHESIS: If a host contacted the reported ZQAgent infrastructure, DNS or outbound connection telemetry may show bloonspace.com or 37.122.150.15.
// ATT&CK    : T1071 Application Layer Protocol (source-mapped)
// SOURCE    : https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/
// AUTHOR    : krlplm
// =====================================================================
// Scope to endpoint DNS and IPv4 connection events.
in(field=#event_simpleName, values=["DnsRequest","NetworkConnectIP4"])
| event_platform=Lin
// Tag the reported C2 domain and IP separately.
| case {
    #event_simpleName=DnsRequest DomainName=/(^|\.)bloonspace\.com$/i | ioc := "domain";
    #event_simpleName=NetworkConnectIP4 RemoteAddressIP4="37.122.150.15" | ioc := "ipv4";
    *;
  }
// Keep hits for process attribution.
| ioc=*
| table([@timestamp, aid, ComputerName, #event_simpleName, ioc, DomainName, RemoteAddressIP4, RemotePort, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Infrastructure may change ownership; validate DNS and connection timing.

## Validation

- Remove the IOC matching stages and check DNS and network event coverage. Check syntax in Falcon over 1h and use `fieldset()` to confirm fields.

## Triage / next pivots

- Pivot on aid and ContextProcessId to ProcessRollup2, file writes and logons ±1h.

## Notes / limitations

- DNS and network events do not prove successful C2 or expose HTTP content.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
