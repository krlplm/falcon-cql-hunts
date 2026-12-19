# Find the reported GhostFrame ELF hash

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261111-ghostframe-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-11 |
| Report / topic | Recorded Future Insikt — GhostFrame and TAG-218 |
| Source | [GhostFrame: A New ESXi Implant Linked to Settra Ransomware](https://www.recordedfuture.com/blog/ghostframe-esxi-implant-settra-ransomware) (Recorded Future Insikt; publication date unstated in source text) · **CVE:** CVE-2026-0257 (VPN context only; GhostFrame requires existing root access) |
| MITRE ATT&CK | T1105 Ingress Tool Transfer (analyst-mapped) |
| CVE | CVE-2026-0257 |
| Type | IOC-based |
| Platform / data source | Platform: Win \| Mac \| Lin · Data sources: `ProcessRollup2`, `ImageHash`, `NewExecutableWritten`, `PeFileWritten`, `NewScriptWritten` |
| Recommended window | 30d in chunks |
| Query cost | low |
| Hit confidence | high |

## Description

If the recovered GhostFrame sample reaches a Falcon host, we expect its SHA-256 in execution, module or file-write telemetry.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261111-ghostframe-02
// TITLE     : Find the reported GhostFrame ELF hash
// HYPOTHESIS: If the recovered GhostFrame sample reaches a Falcon host, we expect its SHA-256 in execution, module or file-write telemetry.
// ATT&CK    : T1105
// SOURCE    : https://www.recordedfuture.com/blog/ghostframe-esxi-implant-settra-ransomware
// AUTHOR    : krlplm
// =====================================================================
// Search confirmed hash-bearing event families on any covered host, including Linux.
#event_simpleName=/^(ProcessRollup2|ImageHash|NewExecutableWritten|PeFileWritten|NewScriptWritten)$/
// Exact source sample identity, independent of names and behavior.
| in(field=SHA256HashData, values=["a05eae6d07b82e2e5451a72266f21fbaf76486ef4920a820988de93e15353a10"], ignoreCase=true)
// TELEMETRY: Linux ELF write coverage and file-write hash population depend on sensor/policy.
// Retain both execution and file-event linkage fields.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, FileName, ImageFileName, TargetFileName, SHA256HashData, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Authorized sample repositories and malware labs can match; verify execution separately from storage.

## Validation

- Not executed against Falcon. Test syntax over 1h in Advanced Event Search. Remove behavioral/IOC filters, keep event/platform scope, and append `| fieldset()` to confirm telemetry and fields. Validate a known positive and a negative control before operational use.

## Triage / next pivots

- Resolve execution by aid+TargetProcessId, or other events by aid+ContextProcessId, to ProcessRollup2. Review the process tree, DNS/network activity, file writes and host logons ±1h. For a child execution, resolve its parent by aid+ParentProcessId.

## Notes / limitations

- A write hit does not prove execution. Modified samples evade exact hashes. Absence of Linux file-write hashes is a coverage gap, not a clean result.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
