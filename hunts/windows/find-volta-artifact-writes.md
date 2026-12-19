# Find VOLTA artifact writes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261101-talos-volta-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-01 |
| Report / topic | Cisco Talos — Appraisal by AI: Model-driven victim prioritization in the VOLTA infostealer |
| Source | [Appraisal by AI: Model-driven victim prioritization in the VOLTA infostealer](https://blog.talosintelligence.com/appraisal-by-ai-model-driven-victim-prioritization-in-the-volta-infostealer/) (Cisco Talos, 2026-10-31) · **CVE:** n/a |
| MITRE ATT&CK | T1074.001, T1560.002 (analyst-mapped; technique names in notes) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `NewExecutableWritten, PeFileWritten, NewScriptWritten` |
| Recommended window | 7d; widen in chunks |
| Query cost | low |
| Hit confidence | medium |

## Description

If VOLTA stages its collection and AI dossier, we expect writes bearing the reported artifact basenames.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261101-talos-volta-02
// TITLE     : Find VOLTA artifact writes
// HYPOTHESIS: If VOLTA stages its collection and AI dossier, we expect writes bearing the reported artifact basenames.
// ATT&CK    : T1074.001, T1560.002 (analyst-mapped)
// SOURCE    : https://blog.talosintelligence.com/appraisal-by-ai-model-driven-victim-prioritization-in-the-volta-infostealer/
// AUTHOR    : krlplm
// =====================================================================

// [1] Use only guide-confirmed file-write event families.
#event_simpleName=/^(NewExecutableWritten|PeFileWritten|NewScriptWritten)$/ event_platform=Win
// TELEMETRY: these families are not general TXT/ZIP auditing; coverage may be absent.
// [2] Tail-match source basenames without assuming drive letters or unreported directories.
| TargetFileName=/\\(volta_debug\.txt|Identity_Report\.txt|AI_Analysis\.txt|volta_(log|dox|doxnet)\.zip)$/i
// [3] Preserve writer linkage for attribution to PR2.
| table([@timestamp, aid, ComputerName, #event_simpleName, TargetFileName, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Report names can collide with benign files. Prioritize VOLTA-prefixed names and multiple artifacts from one writer. No exclusions.

## Validation

- Remove stage [2] and check write-event coverage. Test whether benign TXT/ZIP writes are emitted on an authorized test host before relying on this hunt.
- Check all referenced fields with `fieldset()` and validate syntax in Falcon over 1h; review volume/runtime and peer-review the mapping. Tenant execution and positive tests remain pending: no Falcon access was used.

## Triage / next pivots

- Resolve ContextProcessId to PR2 TargetProcessId on the same aid for UserName and process ancestry. Check whether volta_debug.txt resides in the user’s AppData; correlate DNS and browser children.

## Notes / limitations

- The volta_*.zip selector is restricted to the three literal source names. Confirmed executable/script-write events may not emit these TXT/ZIP artifacts: zero results provide no assurance. T1074.001 is Local Data Staging; T1560.002 is Archive via Library, an inference from in-process staging rather than a reported external archiver.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
