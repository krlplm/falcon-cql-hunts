# Find local SOCKS5 binding

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261024-mythicratatoskr-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-24 |
| Report / topic | ESET — MythicRatatoskr |
| Source | [MythicRatatoskr](https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration/) (2026-10-22) · **CVE:** n/a |
| MITRE ATT&CK | T1090.001 Internal Proxy; T1572 Protocol Tunneling (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `NetworkListenIP4` |
| Recommended window | 24h–7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If the accompanying proxy runs, it may bind loopback port 33690.

## Query

```cql
// HUNT-ID: CTI-20261024-mythicratatoskr-02
// TITLE: Find local SOCKS5 binding
// HYPOTHESIS: If the accompanying proxy runs, it may bind loopback port 33690.
// ATT&CK: T1090.001, T1572
// SOURCE: https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration/
// AUTHOR    : krlplm
#event_simpleName=NetworkListenIP4 event_platform=Win // Listener evidence.
| LocalAddressIP4="127.0.0.1" LocalPort="33690" // Source binding; behavioral lead.
| table([@timestamp, aid, ComputerName, ContextProcessId, LocalAddressIP4, LocalPort], limit=500) // Owning-process pivot.
```

## Tuning / false positives

- Other local software can bind this port.

## Validation

- Drop narrowing filters; check event controls and `fieldset()` over 1h in Falcon.

## Triage / next pivots

- Resolve owner PR2; inspect persistence and overlay connections.

## Notes / limitations

- Binding proves neither SOCKS nor tunneling; yggstack hides inner C2.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
