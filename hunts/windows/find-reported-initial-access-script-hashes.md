# Find reported initial access script hashes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261031-adcs-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-31 |
| Report / topic | Microsoft — Help desk impersonation and AD CS abuse |
| Source | [From help desk impersonation to AD CS abuse: Investigating ESC1 and ESC8 intrusion paths](https://www.microsoft.com/en-us/security/blog/2026/10/30/help-desk-impersonation-ad-cs-abuse-investigating-esc1-esc8-intrusion-paths/) (Microsoft Threat Intelligence, 2026-10-30) · **CVE:** n/a |
| MITRE ATT&CK | T1059.007 JavaScript/JScript; T1059.006 Python (Python mapping analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2, ImageHash, NewScriptWritten, NewExecutableWritten, PeFileWritten |
| Recommended window | 30d in short batches |
| Query cost | low |
| Hit confidence | high for artifact identity |

## Description

If the published initial access scripts are collected with hashes, artifact telemetry should contain one of the three SHA256 values.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261031-adcs-01
// TITLE     : Find reported initial access script hashes
// HYPOTHESIS: If the published initial access scripts are collected with hashes, artifact telemetry should contain one of the three SHA256 values.
// ATT&CK    : T1059.007 JavaScript/JScript; T1059.006 Python (Python mapping analyst-mapped)
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/10/30/help-desk-impersonation-ad-cs-abuse-investigating-esc1-esc8-intrusion-paths/
// AUTHOR    : krlplm
// =====================================================================
// Include script writes because process hashes normally identify the interpreter.
#event_simpleName=/^(ProcessRollup2|ImageHash|NewScriptWritten|NewExecutableWritten|PeFileWritten)$/ event_platform=Win
// Copy all three source hashes exactly, allowing telemetry casing differences.
// VERIFY FIELD: SHA256HashData on NewScriptWritten (guide: "on some" file-write events)
| in(field=SHA256HashData, values=["85b6c424117494d3056e88689dbc94c75e9afdb187a339714043aec0da109f17", "f326201269f1ee2f803ae435317507263bb6e0dbfdeb70bd1bb5446e2e46f001", "06c5c14f043aee3bcc5843b5f50909623d5c9a6239a7c1fba9cddad4111469e7"], ignoreCase=true)
// Retain the artifact and originating process for investigation.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, FileName, ImageFileName, TargetFileName, SHA256HashData, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Authorized research copies may match; verify provenance before any exclusion.

## Validation

- Not run against Falcon. Parse over 1h in the console; remove detection filters to confirm scoped events exist, then use `fieldset()` to verify required fields. Confirm a known positive and inspect result/truncation warnings before widening.

## Triage / next pivots

- Pivot on aid plus Falcon process IDs: child ParentProcessId to parent TargetProcessId; event ContextProcessId to PR2 TargetProcessId. Review DNS/network, file writes and logons ±1h. For tasks, resolve the action to PR2 on the same aid. Confirm source-specific evidence in the notes below.

## Notes / limitations

- PR2 hashes the runtime, not the script operand. // TELEMETRY: NewScriptWritten hash population depends on sensor/policy; absent hashes can prevent detection.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
