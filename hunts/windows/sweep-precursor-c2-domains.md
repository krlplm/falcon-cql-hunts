# Sweep precursor C2 domains

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261024-mythicratatoskr-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-24 |
| Report / topic | ESET — MythicRatatoskr |
| Source | [MythicRatatoskr](https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration/) (2026-10-22) · **CVE:** n/a |
| MITRE ATT&CK | T1105 Ingress Tool Transfer; T1071.001 Web Protocols |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `DnsRequest` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If the precursor chain ran, DNS may show C2 or download infrastructure.

## Query

```cql
// HUNT-ID: CTI-20261024-mythicratatoskr-01
// TITLE: Sweep precursor C2 domains
// HYPOTHESIS: If the precursor chain ran, DNS may show C2 or download infrastructure.
// ATT&CK: T1105, T1071.001
// SOURCE: https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration/
// AUTHOR    : krlplm
#event_simpleName=DnsRequest event_platform=Win // Precursor evidence.
| DomainName=/^(uztickets\.com|egyptanimals\.com)\.?$/i // Literal refanged source hosts.
| table([@timestamp, aid, ComputerName, ContextProcessId, DomainName], limit=500) // Keep attribution.
```

## Tuning / false positives

- Research and domain reuse need context.

## Validation

- Drop narrowing filters; check event controls and `fieldset()` over 1h in Falcon.

## Triage / next pivots

- Resolve PR2; inspect UpdateMonitor Run value and ieupdate service.

## Notes / limitations

- SHA-1s omitted; public Yggdrasil peers are legitimate infrastructure.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
