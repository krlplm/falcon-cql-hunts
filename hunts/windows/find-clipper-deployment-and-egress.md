# Find clipper deployment and egress

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261024-aokigahara-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-24 |
| Report / topic | Check Point — Aokigahara |
| Source | [Infostealer riding the AI Train](https://research.checkpoint.com/2026/infostealer-riding-the-ai-train/) (2026-10-23) · **CVE:** n/a |
| MITRE ATT&CK | T1105 Ingress Tool Transfer; T1115 Clipboard Data (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `NewExecutableWritten, PeFileWritten, NetworkConnectIP4` |
| Recommended window | 24h–7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If the clipper handler runs, its writer may also connect outbound.

## Query

```cql
// HUNT-ID: CTI-20261024-aokigahara-02
// TITLE: Find clipper deployment and egress
// HYPOTHESIS: If the clipper handler runs, its writer may also connect outbound.
// ATT&CK: T1105, T1115
// SOURCE: https://research.checkpoint.com/2026/infostealer-riding-the-ai-train/
// AUTHOR    : krlplm
#event_simpleName=/^(NewExecutableWritten|PeFileWritten|NetworkConnectIP4)$/ event_platform=Win // Deployment/egress.
| falconPID := ContextProcessId // Unify key (all three events use ContextProcessId).
| selfJoinFilter(field=[aid, falconPID], where=[{#event_simpleName=/^(NewExecutableWritten|PeFileWritten)$/ TargetFileName=/\\(HarddiskVolume\d+|[A-Z]:)\\Microsoft\\Vault\\[^\\]+$/i}, {#event_simpleName=NetworkConnectIP4}]) // Same actor writes report's clipper directory and connects.
| table([@timestamp, aid, ComputerName, falconPID, #event_simpleName, TargetFileName, RemoteAddressIP4, RemotePort], limit=500) // Review both sides.
```

## Tuning / false positives

- Legitimate software may use this directory.

## Validation

- Drop narrowing filters; check event controls and `fieldset()` over 1h in Falcon.

## Triage / next pivots

- Inspect writer PR2, payload and AI/browser credential exposure.

## Notes / limitations

- Co-occurrence, not ordered chain or proven clipboard access; use 24h.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
