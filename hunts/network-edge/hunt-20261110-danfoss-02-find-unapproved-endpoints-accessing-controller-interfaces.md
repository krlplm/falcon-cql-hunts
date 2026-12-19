# Find unapproved endpoints accessing controller interfaces

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261110-danfoss-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-10 |
| Report / topic | Sekoia — The Cold Chain on Fire : Unpatched Danfoss controllers exploited |
| Source | [The Cold Chain on Fire : Unpatched Danfoss controllers exploited](https://www.sekoia.com/blog/the-cold-chain-on-fire-unpatched-danfoss-controllers-exploited) (Sekoia, 2026-11-10) · **CVE:** CVE-2025-41450 (possible, unconfirmed use); non-public rename-user flaw has no supplied CVE |
| MITRE ATT&CK | T1021 Remote Services; T0886 Remote Services (ICS) (analyst-mapped) |
| CVE | CVE-2025-41450 |
| Type | Behavioral |
| Platform / data source | Platform: Win \| Mac \| Lin · Data sources: `NetworkConnectIP4` |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If an unapproved endpoint accesses controller administration interfaces, we expect web-port connections to inventoried controllers from an aid outside the maintenance allowlist.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261110-danfoss-02
// TITLE     : Find unapproved endpoints accessing controller interfaces
// HYPOTHESIS: If an unapproved endpoint accesses controller administration interfaces, we expect web-port connections to inventoried controllers from an aid outside the maintenance allowlist.
// ATT&CK    : T1021 Remote Services; T0886 Remote Services (ICS)
// SOURCE    : https://www.sekoia.com/blog/the-cold-chain-on-fire-unpatched-danfoss-controllers-exploited
// AUTHOR    : krlplm
// =====================================================================
// Endpoint vantage on controller web access.
#event_simpleName=NetworkConnectIP4
// Generic behavioral web ports, not report IOCs; add inventory-confirmed management ports.
| in(field="RemotePort", values=["80","443"])
// REQUIRED: replace with actual controller IPv4 inventory; no controller addresses were supplied.
| in(field="RemoteAddressIP4", values=["<CONTROLLER_IPV4_1>","<CONTROLLER_IPV4_2>"])
// REQUIRED: exclude approved engineering/maintenance aids after reviewing the inventory.
| !in(field="aid", values=["<APPROVED_ENGINEERING_AID>","<APPROVED_MAINTENANCE_AID>"])
// Retain per-connection evidence even when ComputerName is missing.
| table([@timestamp, aid, ComputerName, ContextProcessId, RemoteAddressIP4, RemotePort], limit=1000)
```

## Tuning / false positives

- Fill both inventory lists. Alternatively replace the destination in() stage with cidr(RemoteAddressIP4, subnet=["<CONTROLLER_CIDR>"]); this is analyst input, not an IOC.

## Validation

- Remove the aid exclusion and verify a known maintenance workstation reaching a known controller. Run the event/platform scope alone and inspect `fieldset()` to confirm fields. Validate syntax over 1h in Falcon; no live validation was performed offline.

## Triage / next pivots

- Resolve the host by `aid`; pivot `aid` + `ContextProcessId` to ProcessRollup2 `TargetProcessId` for file/network hits. For process hits, resolve `ParentProcessId` to the parent's `TargetProcessId` on the same aid. Inspect descendants, DNS, file activity and logons ±1h.

## Notes / limitations

- ComputerName is optional display context on network events; it is never required, grouped on or used for allowlisting. Resolve missing names through aid inventory. Falcon does not run on these controllers; endpoint connections cannot establish authentication or configuration changes.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
