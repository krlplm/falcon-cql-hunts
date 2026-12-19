# Find discovery commands spawned by staged runtimes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261031-adcs-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-31 |
| Report / topic | Microsoft — Help desk impersonation and AD CS abuse |
| Source | [From help desk impersonation to AD CS abuse: Investigating ESC1 and ESC8 intrusion paths](https://www.microsoft.com/en-us/security/blog/2026/10/30/help-desk-impersonation-ad-cs-abuse-investigating-esc1-esc8-intrusion-paths/) (Microsoft Threat Intelligence, 2026-10-30) · **CVE:** n/a |
| MITRE ATT&CK | T1016 System Network Configuration Discovery; T1057 Process Discovery; T1082 System Information Discovery |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 24h initially; widen to 7d after tuning |
| Query cost | medium |
| Hit confidence | medium |

## Description

If a staged runtime discovers its host, its direct child should run ipconfig /all, tasklist or a Windows version registry query.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261031-adcs-03
// TITLE     : Find discovery commands spawned by staged runtimes
// HYPOTHESIS: If a staged runtime discovers its host, its direct child should run ipconfig /all, tasklist or a Windows version registry query.
// ATT&CK    : T1016 System Network Configuration Discovery; T1057 Process Discovery; T1082 System Information Discovery
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/10/30/help-desk-impersonation-ad-cs-abuse-investigating-esc1-esc8-intrusion-paths/
// AUTHOR    : krlplm
// =====================================================================
// Start with the small discovery-tool set supported by the source.
#event_simpleName=ProcessRollup2 event_platform=Win
// Case-insensitive basename membership reduces command-line scans.
| in(field=FileName, values=["ipconfig.exe","tasklist.exe","reg.exe"], ignoreCase=true)
// Tag the specific discovery operations rather than all reg executions.
| case {
    FileName=/^ipconfig\.exe$/i CommandLine=/\s\/all(\s|$)/i | discovery := "network configuration";
    FileName=/^tasklist\.exe$/i | discovery := "process list";
    FileName=/^reg\.exe$/i CommandLine=/\squery\s/i CommandLine=/\\Microsoft\\Windows NT\\CurrentVersion/i | discovery := "Windows version";
    *;
  }
// Keep only supported discovery candidates.
| discovery=*
// Resolve the actual parent with sensor and Falcon PID, never RawProcessId.
| join(query={
    #event_simpleName=ProcessRollup2 event_platform=Win
    // Staging plus script execution permits renamed runtime candidates.
    | ImageFileName=/\\AppData\\Roaming\\KB[0-9]+\\.*\.exe$/i
    | CommandLine=/\.(js|mjs|cjs|java|py)(["\s]|$)/i
    // Preserve the parent evidence without overwriting child fields.
    | runtimeImage := ImageFileName
    | runtimeCommand := CommandLine
  }, field=[aid, ParentProcessId], key=[aid, TargetProcessId], include=[runtimeImage, runtimeCommand], mode=inner)
// Present discovery and attributed runtime together.
| table([@timestamp, aid, ComputerName, UserName, discovery, FileName, CommandLine, TargetProcessId, ParentProcessId, runtimeImage, runtimeCommand], limit=1000)
```

## Tuning / false positives

- Inventory agents perform these commands. Review staged parent provenance before adding a documented parent-image exclusion.

## Validation

- Not run against Falcon. Parse over 1h in the console; remove detection filters to confirm scoped events exist, then use `fieldset()` to verify required fields. Confirm a known positive and inspect result/truncation warnings before widening.

## Triage / next pivots

- Pivot on aid plus Falcon process IDs: child ParentProcessId to parent TargetProcessId; event ContextProcessId to PR2 TargetProcessId. Review DNS/network, file writes and logons ±1h. For tasks, resolve the action to PR2 on the same aid. Confirm source-specific evidence in the notes below.

## Notes / limitations

- Direct-parent linkage misses runtime → cmd → discovery; pivot through the intermediate PR2. The Windows version registry key is an analyst-selected behavioral pattern, not a report IOC. Join caps apply.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
