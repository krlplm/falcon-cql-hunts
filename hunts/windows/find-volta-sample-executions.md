# Find VOLTA sample executions

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261101-talos-volta-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-01 |
| Report / topic | Cisco Talos — Appraisal by AI: Model-driven victim prioritization in the VOLTA infostealer |
| Source | [Appraisal by AI: Model-driven victim prioritization in the VOLTA infostealer](https://blog.talosintelligence.com/appraisal-by-ai-model-driven-victim-prioritization-in-the-volta-infostealer/) (Cisco Talos, 2026-10-31) · **CVE:** n/a |
| MITRE ATT&CK | T1204.002 (analyst-mapped; technique names in notes) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 30d in short chunks |
| Query cost | low |
| Hit confidence | high for hash; medium for name |

## Description

If VOLTA executes, we expect its reported hash or sample basename in process telemetry.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261101-talos-volta-01
// TITLE     : Find VOLTA sample executions
// HYPOTHESIS: If VOLTA executes, we expect its reported hash or sample basename in process telemetry.
// ATT&CK    : T1204.002 (analyst-mapped)
// SOURCE    : https://blog.talosintelligence.com/appraisal-by-ai-model-driven-victim-prioritization-in-the-volta-infostealer/
// AUTHOR    : krlplm
// =====================================================================

// [1] Scope Windows process executions.
#event_simpleName=ProcessRollup2 event_platform=Win
// [2] Tag source hash or basename matches independently.
| case {
    SHA256HashData=/^57ef4242666d78c50df145b34023df564f0fad38812d6a580e66433d427e2279$/i | indicator := "SHA256";
    FileName=/^(9BY0tjwOc3ut|yLP9m5J3i2Aw)\.exe$/i | indicator := "sample basename";
    *;
  }
// [3] Keep source indicator hits only.
| indicator=*
// [4] Preserve evidence and process-tree keys.
| table([@timestamp, aid, ComputerName, UserName, indicator, FileName, ImageFileName, SHA256HashData, CommandLine, ParentBaseFileName, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- Basename collisions are possible; prioritize exact hash matches. No exclusions.

## Validation

- Remove stages [2]–[3] for the process-event control. Compare the SHA256 verbatim against the article.
- Check all referenced fields with `fieldset()` and validate syntax in Falcon over 1h; review volume/runtime and peer-review the mapping. Tenant execution and positive tests remain pending: no Falcon access was used.

## Triage / next pivots

- Resolve parent and children on aid + Falcon process IDs; pivot DNS, connections, and writes by ContextProcessId, plus logons ±1h.

## Notes / limitations

- T1204.002 (User Execution: Malicious File) is an investigation mapping; the source does not establish a user-click delivery vector. Self-deletion does not erase historical process telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
