# Find execution of the gfsox SOCKS component

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261111-ghostframe-05` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-11 |
| Report / topic | Recorded Future Insikt — GhostFrame and TAG-218 |
| Source | [GhostFrame: A New ESXi Implant Linked to Settra Ransomware](https://www.recordedfuture.com/blog/ghostframe-esxi-implant-settra-ransomware) (Recorded Future Insikt; publication date unstated in source text) · **CVE:** CVE-2026-0257 (VPN context only; GhostFrame requires existing root access) |
| MITRE ATT&CK | T1090 Proxy, T1572 Protocol Tunneling (analyst-mapped) |
| CVE | CVE-2026-0257 |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2` |
| Recommended window | 24h initially, then 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If the report-named SOCKS component runs on a covered Linux host, we expect a gfsox process execution.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261111-ghostframe-05
// TITLE     : Find execution of the gfsox SOCKS component
// HYPOTHESIS: If the report-named SOCKS component runs on a covered Linux host, we expect a gfsox process execution.
// ATT&CK    : T1090, T1572
// SOURCE    : https://www.recordedfuture.com/blog/ghostframe-esxi-implant-settra-ransomware
// AUTHOR    : krlplm
// =====================================================================
// Hunt the source-named proxy on sensor-covered Linux hosts.
#event_simpleName=ProcessRollup2 event_platform=Lin
// Anchor the basename to avoid incidental command-line mentions.
| FileName=/^gfsox$/i
// Retain executable identity and parent linkage before claiming proxy use.
| table([@timestamp, aid, ComputerName, UserName, FileName, ImageFileName, CommandLine, ParentBaseFileName, SHA256HashData, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- Authorized SOCKS testing or research can match. Review deployment origin and network activity before excluding.

## Validation

- Not executed against Falcon. Test syntax over 1h in Advanced Event Search. Remove behavioral/IOC filters, keep event/platform scope, and append `| fieldset()` to confirm telemetry and fields. Validate a known positive and a negative control before operational use.

## Triage / next pivots

- Resolve execution by aid+TargetProcessId, or other events by aid+ContextProcessId, to ProcessRollup2. Review the process tree, DNS/network activity, file writes and host logons ±1h. For a child execution, resolve its parent by aid+ParentProcessId.

## Notes / limitations

- Execution alone does not demonstrate SOCKS or tunneling. Renaming evades this selector. Actual ESXi deployment needs hypervisor and network telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
