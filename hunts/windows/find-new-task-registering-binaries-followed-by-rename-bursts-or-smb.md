# Find new task-registering binaries followed by rename bursts or SMB

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261105-hyflock-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-05 |
| Report / topic | HYFLOCK Ransomware Evolves with New Builds and Encryption Weaknesses |
| Source | [HYFLOCK Ransomware Evolves with New Builds and Encryption Weaknesses](https://blog.checkpoint.com/security/hyflock-ransomware-evolves-with-new-builds-and-encryption-weaknesses/) (Check Point, 2026-11-04) · **CVE:** n/a |
| MITRE ATT&CK | T1053.005 Scheduled Task; T1486 Data Encrypted for Impact; T1021.002 SMB/Windows Admin Shares (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ScheduledTaskRegistered + ProcessRollup2 + executable writes + FileRenameInfo† / NetworkConnectIP4 |
| Recommended window | ≤1h main search; include earlier write/process evidence in subqueries as retention permits |
| Query cost | high |
| Hit confidence | medium |

## Description

If a newly written binary registers a task and then encrypts files or touches network shares, the same process may produce a subsequent rename burst or SMB connection.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261105-hyflock-02
// TITLE     : Find new task-registering binaries followed by rename bursts or SMB
// HYPOTHESIS: If a newly written binary registers a task and then encrypts files or touches network shares, the same process may produce a subsequent rename burst or SMB connection.
// ATT&CK    : T1053.005 Scheduled Task; T1486 Data Encrypted for Impact; T1021.002 SMB/Windows Admin Shares (analyst-mapped)
// SOURCE    : https://blog.checkpoint.com/security/hyflock-ransomware-evolves-with-new-builds-and-encryption-weaknesses/
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: ContextProcessId† on ScheduledTaskRegistered in Event Data Dictionary; it must identify the registrar, not the task action.
#event_simpleName=ScheduledTaskRegistered event_platform=Win
| taskTime := @timestamp // Preserve registration time before correlations.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win | processTime := @timestamp}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[FileName, ImageFileName, CommandLine, SHA256HashData, UserName, processTime], mode=inner) // Resolve the binary that registered the task.
| SHA256HashData=* // Require a hash for the new-binary evidence.
| join(query={#event_simpleName=/^(NewExecutableWritten|PeFileWritten)$/ event_platform=Win | groupBy([aid, SHA256HashData], function=min(@timestamp, as=writeTime), limit=max)}, field=[aid, SHA256HashData], key=[aid, SHA256HashData], include=[writeTime], mode=inner) // Select a newly written hash on the same host; not a signature-status claim.
| newAge := processTime - writeTime // Measure file arrival before execution.
| test(newAge >= 0) // Require write before execution.
| test(newAge <= 86400000) // Analyst-defined newness: at most 24 hours.
| join(query={
    // VERIFY FIELD: FileRenameInfo†, TargetFileName† and ContextProcessId† for rename telemetry in Event Data Dictionary.
    #event_simpleName=/^(FileRenameInfo|NetworkConnectIP4)$/ event_platform=Win
    | case {
        #event_simpleName=FileRenameInfo | signal := "rename";
        #event_simpleName=NetworkConnectIP4 RemotePort=445 | signal := "SMB";
        *;
      } // Retain only renames and SMB, with no invented ransom extension.
    | signal=* // Remove unrelated network traffic.
    | groupBy([aid, ContextProcessId, signal], function=[count(as=events), count(TargetFileName, distinct=true, as=files), min(@timestamp, as=activityStart), max(@timestamp, as=activityEnd), collect([TargetFileName, RemoteAddressIP4], limit=10, separator=" | ")], limit=max)
  }, field=[aid, ContextProcessId], key=[aid, ContextProcessId], include=[signal, events, files, activityStart, activityEnd, TargetFileName, RemoteAddressIP4], mode=inner) // Correlate activity to the registrar process, not merely the host.
| delay := activityStart - taskTime // Demand subsequent activity within a bounded interval.
| test(delay >= 0) // Exclude activity beginning before task registration.
| test(delay <= 1800000) // First activity must follow within 30 minutes.
| span := activityEnd - activityStart // Bound the candidate burst.
| test(span <= 600000) // At most ten minutes of activity in the selected window.
| case {
    signal="rename" test(files >= 100) | evidence := "mass rename candidate";
    signal="SMB" | evidence := "network-share candidate";
    *;
  } // Alternative ransomware follow-on evidence; thresholds are analyst choices.
| evidence=* // Preserve only qualified sequences.
| table([taskTime, aid, ComputerName, UserName, TaskName, TaskExecCommand, TaskExecArguments, ContextProcessId, FileName, ImageFileName, CommandLine, SHA256HashData, writeTime, evidence, files, events, activityStart, activityEnd, TargetFileName, RemoteAddressIP4], limit=1000) // Present the temporal and process evidence.
```

## Tuning / false positives

- Software updaters, backup tools and deployment agents may create tasks and modify many files or contact shares. Inspect task XML and action process; tune the 100-file/10-minute and 24-hour-newness thresholds.

## Validation

- Not tenant-tested. Run the event/platform scope alone over 1h, then `fieldset()` to verify fields; restore filters incrementally. Check editor errors and truncation warnings. Confirm a known positive in an authorized lab or retained telemetry.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs: execution `TargetProcessId`, child `ParentProcessId`, and file/DNS/network `ContextProcessId`. Review the process tree, file writes, network destinations and logons ±1h.

## Notes / limitations

- Conditional correlation: validate registrar attribution and rename schema first. This implements the newly written alternative; unsigned status is not assumed or inferred from missing signer fields. It misses schtasks.exe intermediaries, task-action processes, System-attributed SMB, and activity preceding the first aggregate timestamp. Window-wide aggregates can miss longer activity; inspect raw timelines and rerun short slices. SMB is only a share-access candidate, and renames do not prove encryption. Check Point reports 500 successful renames in a lab, not an operational detection threshold; it provides no ransom extension or sample IOC.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
