# Find the published SnakeKeylogger MD5

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261113-snakekeylogger-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-13 |
| Report / topic | ASEC — SnakeKeylogger |
| Source | [Beware of phishing emails disguised as quote requests (SnakeKeylogger)](https://asec.ahnlab.com/en/96495/) · **CVE:** n/a |
| MITRE ATT&CK | T1055.012 Process Hollowing (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2`, `ImageHash`, `PeFileWritten` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | high |

## Description

If the published sample appears in hashed events, we expect its literal MD5.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261113-snakekeylogger-01
// TITLE     : Find the published SnakeKeylogger MD5
// HYPOTHESIS: the published sample appears in hashed events, we expect its literal MD5.
// ATT&CK    : T1055.012 Process Hollowing
// SOURCE    : https://asec.ahnlab.com/en/96495/
// AUTHOR    : krlplm
// =====================================================================
in(field=#event_simpleName, values=["ProcessRollup2","ImageHash","PeFileWritten"]) // Cover available executable/module hash surfaces.
| event_platform=Win // Scope the reported infection platform.
| MD5HashData=/^e89c8668c8b5041768a59c1532edf2ad$/i // Literal lower-case MD5 from ASEC.
// VERIFY FIELD: MD5HashData† availability on PeFileWritten in Event Data Dictionary.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, TargetProcessId, ContextProcessId, ImageFileName, TargetFileName, MD5HashData], limit=1000) // Preserve stable analyst columns and bounded output.
```

## Tuning / false positives

- Distinguish execution from quarantine, analysis and sample collections.

## Validation

- Run the event/platform scope alone over 1h with `| fieldset()`; confirm required fields and nonzero telemetry. Restore filters and check Falcon editor syntax, volume and any join truncation warnings. A zero result can reflect missing telemetry. No live tenant execution or positive test was performed locally.

## Triage / next pivots

- Link `aid` + `ContextProcessId` to process `aid` + `TargetProcessId`, or inspect the returned process and its parent via ParentProcessId. Pivot to DNS, network, file writes and logons on that aid ±1h; retain original artifacts for review.

## Notes / limitations

- Hash matching does not prove hollowing. ASEC describes JavaScript → PowerShell decryption → aspnet_compiler.exe hollowing. Injected in-memory payloads can evade on-disk hash checks.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
