# Find OXLoader distribution and C2 infrastructure

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261124-oxloader-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-24 |
| Report / topic | Malwarebytes — OXLoader abuses DLL hijacking to distribute different malware families |
| Source | [OXLoader abuses DLL hijacking to distribute different malware families](https://www.malwarebytes.com/blog/threat-intel/2026/11/oxloader-abuses-dll-hijacking-to-distribute-different-malware-families) (Malwarebytes, 2026-11-23) · **CVE:** n/a |
| MITRE ATT&CK | T1105 Ingress Tool Transfer; T1071 Application Layer Protocol (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `DnsRequest`, `NetworkConnectIP4` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If a host resolved a reported OXLoader distribution domain or connected to a reported LOLD C2 IP, DNS or network events may contain those indicators.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261124-oxloader-02
// TITLE     : Find OXLoader distribution and C2 infrastructure
// HYPOTHESIS: If a host resolved a reported OXLoader distribution domain or connected to a reported LOLD C2 IP, DNS or network events may contain those indicators.
// ATT&CK    : T1105 Ingress Tool Transfer; T1071 Application Layer Protocol (analyst-mapped)
// SOURCE    : https://www.malwarebytes.com/blog/threat-intel/2026/11/oxloader-abuses-dll-hijacking-to-distribute-different-malware-families
// AUTHOR    : krlplm
// =====================================================================
// Scope to DNS and outbound IPv4 telemetry.
in(field=#event_simpleName, values=["DnsRequest","NetworkConnectIP4"])
| event_platform=Win
// Include the hosts in the source URL indicators as well as its domain list.
| case {
    #event_simpleName=DnsRequest DomainName=/(^|\.)(guestsisfilesjpmp\.com|wovplaying\.help|biklonasmain\.net|videohostinginsort\.net|videovisitors\.com|oz-cloud\.com|smartkitcheneg\.com)$/i | ioc := "distribution domain";
    #event_simpleName=NetworkConnectIP4 | in(field="RemoteAddressIP4", values=["217.60.102.123","91.92.243.204"]) | ioc := "LOLD C2 ipv4";
    *;
  }
// Keep matches with the process context.
| ioc=*
| table([@timestamp, aid, ComputerName, #event_simpleName, ioc, DomainName, RemoteAddressIP4, RemotePort, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Domain or IP ownership can change; verify process and timing.

## Validation

- Remove IOC stages and confirm DNS and network events exist. Check syntax in Falcon over 1h and use `fieldset()` to confirm fields.

## Triage / next pivots

- Resolve the process using aid and ContextProcessId; inspect downloads, module loads and logons ±1h.

## Notes / limitations

- Endpoint network telemetry cannot confirm the source URL paths or Hermes HTTP requests.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
