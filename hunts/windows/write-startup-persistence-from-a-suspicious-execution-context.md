# Write startup persistence from a suspicious execution context

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261117-retadup-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-17 |
| Report / topic | Kaspersky — Retadup revives from USB drives and downloads CoffeeLoader |
| Source | [The Retadup worm revives from old USB drives to download CoffeeLoader](https://www.kaspersky.com/blog/retadup-worm-resurrected-brings-coffeeloader-infections/56677/) (Kaspersky, 2026-11-16) · **CVE:** n/a |
| MITRE ATT&CK | T1547.001 Registry Run Keys / Startup Folder; T1112 Modify Registry (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `AsepValueUpdate`, `RegGenericValueUpdate`, `NewExecutableWritten`, `PeFileWritten`, `NewScriptWritten` + `ProcessRollup2` |
| Recommended window | 7d; begin 24h |
| Query cost | high |
| Hit confidence | low to medium after USB/time correlation |

## Description

If AutoIt or code in removable/user-writable locations creates startup persistence, Falcon may attribute Run-key or Startup-folder writes to that process.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261117-retadup-03
// TITLE     : Write startup persistence from a suspicious execution context
// HYPOTHESIS: If AutoIt or code in removable/user-writable locations creates startup persistence, Falcon may attribute Run-key or Startup-folder writes to that process.
// ATT&CK    : T1547.001 Registry Run Keys / Startup Folder; T1112 Modify Registry (analyst-mapped)
// SOURCE    : https://www.kaspersky.com/blog/retadup-worm-resurrected-brings-coffeeloader-infections/56677/
// AUTHOR    : krlplm
// =====================================================================
#event_simpleName=/^(AsepValueUpdate|RegGenericValueUpdate|NewExecutableWritten|PeFileWritten|NewScriptWritten)$/ event_platform=Win // Limit to registry and executable/script writes; collection depends on policy.
| case { // Generic persistence locations are behavioral, not source IOC paths.
    #event_simpleName=/^(AsepValueUpdate|RegGenericValueUpdate)$/ RegObjectName=/\\Software\\(WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\(Run|RunOnce|RunOnceEx|Policies\\Explorer\\Run)$/i | persistence := "Run-key write";
    #event_simpleName=/^(NewExecutableWritten|PeFileWritten|NewScriptWritten)$/ TargetFileName=/\\Start Menu\\Programs\\Startup\\[^\\]+$/i | persistence := "Startup executable/script write";
    *;
  }
| persistence=* // Narrow startup writes before expensive writer attribution.
| join(query={ // Resolve the writing process by Falcon process ID in a top-level join.
    #event_simpleName=ProcessRollup2 event_platform=Win
    | case { // Generic contexts include interpreters and possible renamed compiled code.
        FileName=/^AutoIt3(_x64)?\.exe$/i | actor := "AutoIt interpreter";
        ImageFileName=/\\(Users\\[^\\]+\\(AppData|Downloads|Desktop)|ProgramData|Windows\\Temp|Users\\Public)\\/i | actor := "user-writable image";
        CommandLine=/(^|["\s])[d-z]:\\/i | actor := "candidate removable argument";
        *;
      }
    | actor=* // Reduce the process side to suspicious contexts before correlation.
  }, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[UserName, FileName, ImageFileName, CommandLine, ParentBaseFileName, ParentProcessId, actor], mode=inner) // Join on aid/process identity, never ComputerName or OS PID.
// VERIFY FIELD: drive-letter representation and removable classification† require inventory validation; no registry ACL field is assumed.
| table([@timestamp, aid, ComputerName, UserName, ContextProcessId, FileName, ImageFileName, CommandLine, ParentBaseFileName, ParentProcessId, actor, persistence, RegObjectName, RegValueName, RegStringValue, TargetFileName], limit=1000) // Preserve writer and persistence data for near-USB review.
```

## Tuning / false positives

- Installers and user applications legitimately create startup entries. Allowlist reviewed image path/signer/parent combinations only.

## Validation

- Check each event type with fieldset(); remove persistence filters and join for ingestion controls. Validate aid + ContextProcessId = aid + TargetProcessId linkage and inspect join truncation. Begin with ≤24h.

## Triage / next pivots

- For each hit run hunt [CTI-20261117-retadup-02](execute-autoit-or-explorer-launched-code-from-a-candidate-usb-drive.md) on the same aid during the preceding hour; inspect whether the USB-launched process is the writer or its ancestor. Require both temporal and process-tree corroboration for a near-USB finding; this query does not itself enforce sequence. Review repeated Run-key rewrites and registry audit/ACL evidence for removal prevention.

## Notes / limitations

- The report gives no keys or tampering mechanism: Run/Startup are candidate implementations. T1112 covers writes, not proof of anti-removal changes. Startup LNK/other file types, ACL changes, renamed interpreters and writers starting before the query range can be missed. Extend process history separately if needed; this does not detect GPU decryption.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
