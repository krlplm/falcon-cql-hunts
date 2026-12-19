# Find GhostFrame implant names and deployment path

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261111-ghostframe-04` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-11 |
| Report / topic | Recorded Future Insikt — GhostFrame and TAG-218 |
| Source | [GhostFrame: A New ESXi Implant Linked to Settra Ransomware](https://www.recordedfuture.com/blog/ghostframe-esxi-implant-settra-ransomware) (Recorded Future Insikt; publication date unstated in source text) · **CVE:** CVE-2026-0257 (VPN context only; GhostFrame requires existing root access) |
| MITRE ATT&CK | T1036.004 Masquerade Task or Service, T1037.004 RC Scripts (analyst-mapped) |
| CVE | CVE-2026-0257 |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2`, `NewExecutableWritten` |
| Recommended window | 24h initially, then 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If GhostFrame-like implant artifacts appear on covered Linux hosts, we expect vmhostd/vmhostd-core execution or a write to /opt/vmhostd-core.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261111-ghostframe-04
// TITLE     : Find GhostFrame implant names and deployment path
// HYPOTHESIS: If GhostFrame-like implant artifacts appear on covered Linux hosts, we expect vmhostd/vmhostd-core execution or a write to /opt/vmhostd-core.
// ATT&CK    : T1036.004, T1037.004
// SOURCE    : https://www.recordedfuture.com/blog/ghostframe-esxi-implant-settra-ransomware
// AUTHOR    : krlplm
// =====================================================================
// Cover execution identity and reported deployment path on Linux.
#event_simpleName=/^(ProcessRollup2|NewExecutableWritten)$/ event_platform=Lin
// Tag report-derived artifact evidence without assuming writes contain process names.
| case {
    #event_simpleName=ProcessRollup2 FileName=/^(vmhostd|vmhostd-core)$/i | evidence := "implant-name";
    #event_simpleName=ProcessRollup2 ImageFileName=/\/opt\/vmhostd-core$/i | evidence := "implant-path-execution";
    #event_simpleName=NewExecutableWritten TargetFileName=/\/opt\/vmhostd-core$/i | evidence := "implant-path-write";
    *;
  }
// Pass only source-grounded implant artifacts to triage.
| evidence=*
// TELEMETRY: Linux write events and altered process-name visibility vary by sensor/policy.
// Preserve event-specific process IDs and full paths for attribution.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, evidence, FileName, ImageFileName, TargetFileName, CommandLine, ParentBaseFileName, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Validate any legitimate software or lab sample handling by full path, hash and parent before excluding.

## Validation

- Not executed against Falcon. Test syntax over 1h in Advanced Event Search. Remove behavioral/IOC filters, keep event/platform scope, and append `| fieldset()` to confirm telemetry and fields. Validate a known positive and a negative control before operational use.

## Triage / next pivots

- Resolve execution by aid+TargetProcessId, or other events by aid+ContextProcessId, to ProcessRollup2. Review the process tree, DNS/network activity, file writes and host logons ±1h. For a child execution, resolve its parent by aid+ParentProcessId.

## Notes / limitations

- These source-derived artifact selectors do not establish RC script persistence. T1037.004 is contextual: local.sh and auto-backup.sh activity requires ESXi logs. Process masquerading can hide the original basename; no ESXi sensor coverage is claimed.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
