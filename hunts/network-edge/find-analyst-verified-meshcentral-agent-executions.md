# Find analyst-verified MeshCentral agent executions

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261111-ghostframe-06` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-11 |
| Report / topic | Recorded Future Insikt — GhostFrame and TAG-218 |
| Source | [GhostFrame: A New ESXi Implant Linked to Settra Ransomware](https://www.recordedfuture.com/blog/ghostframe-esxi-implant-settra-ransomware) (Recorded Future Insikt; publication date unstated in source text) · **CVE:** CVE-2026-0257 (VPN context only; GhostFrame requires existing root access) |
| MITRE ATT&CK | T1219 Remote Access Software (analyst-mapped) |
| CVE | CVE-2026-0257 |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 24h initially, then 7d |
| Query cost | low |
| Hit confidence | low |

## Description

If MeshCentral provides Windows persistence, we may observe an execution with an analyst-verified MeshAgent basename.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261111-ghostframe-06
// TITLE     : Find analyst-verified MeshCentral agent executions
// HYPOTHESIS: If MeshCentral provides Windows persistence, we may observe an execution with an analyst-verified MeshAgent basename.
// ATT&CK    : T1219
// SOURCE    : https://www.recordedfuture.com/blog/ghostframe-esxi-implant-settra-ransomware
// AUTHOR    : krlplm
// =====================================================================
// Apply the guide-supported Windows execution pattern to RMM triage.
#event_simpleName=ProcessRollup2 event_platform=Win
// VERIFY FIELD: FileName values MeshAgent/meshagent† are analyst-verify assumptions;
// the source reports MeshCentral but does not confirm an agent binary name.
// Behavioral, not report IOCs: optional executable suffix is also analyst-verify†.
| FileName=/^meshagent(\.exe)?$/i
// Preserve possible install arguments without inventing installer switches or service names.
| table([@timestamp, aid, ComputerName, UserName, FileName, ImageFileName, CommandLine, ParentBaseFileName, SHA256HashData, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- MeshCentral is legitimate RMM. Confirm approved deployment, configured server and change records; verify actual agent naming before operationalizing.

## Validation

- Not executed against Falcon. Test syntax over 1h in Advanced Event Search. Remove behavioral/IOC filters, keep event/platform scope, and append `| fieldset()` to confirm telemetry and fields. Validate a known positive and a negative control before operational use.

## Triage / next pivots

- Resolve execution by aid+TargetProcessId, or other events by aid+ContextProcessId, to ProcessRollup2. Review the process tree, DNS/network activity, file writes and host logons ±1h. For a child execution, resolve its parent by aid+ParentProcessId.

## Notes / limitations

- Analyst-verify candidate: neither source nor guide confirms the agent basename. This execution pattern may include installers but does not prove installation or persistence. No additional binary aliases are asserted.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
