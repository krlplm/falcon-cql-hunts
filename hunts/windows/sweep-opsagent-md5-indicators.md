# Sweep OpsAgent MD5 indicators

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261119-auditteam-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-19 |
| Report / topic | Securelist — AuditTeam OpsAgent |
| Source | [Securelist AuditTeam](https://securelist.com/auditteam-opsagent-forced-audit/122031/) · **CVE:** n/a |
| MITRE ATT&CK | T1105, T1562.001 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2, ImageHash and file writes |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If a reported stager or driver hash is observed, this telemetry may reveal it.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261119-auditteam-01
// TITLE     : Sweep OpsAgent MD5 indicators
// HYPOTHESIS: a reported stager or driver hash is observed
// ATT&CK    : T1105, T1562.001
// SOURCE    : https://securelist.com/auditteam-opsagent-forced-audit/122031/
// AUTHOR    : krlplm
// =====================================================================
// Scope to file-hash-bearing event types.
in(field=#event_simpleName, values=["ProcessRollup2","ImageHash","NewExecutableWritten","PeFileWritten","NewScriptWritten"])
// Five stagers plus the legitimate signed Jiangmin driver, which can be abused for BYOVD.
| in(field=MD5HashData, values=["d3e49dceb89a25f5da4ff0c42e996857","bd4c327ad208cb722ad25e43ea3f35fc","5d1425ab3dad1d2de053f69529d227e1","f0d5752054f6b7af1325ea340c4326d0","83768e994c6bb72d0b430b98a71ec8d6","109cdc24ccd4872a3e4bf6f2d4f3c3d4"], ignoreCase=true)
// Keep file context; the driver hash alone does not establish malicious use.
| table([@timestamp, aid, ComputerName, #event_simpleName, FileName, ImageFileName, TargetFileName, MD5HashData, ContextProcessId], limit=1000)
```

## Tuning / false positives

- The Jiangmin driver is legitimate and signed; investigate use and context before attribution.

## Validation

- Check MD5HashData population across event types.

## Triage / next pivots

- Review the event and host context; pivot on `aid` and Falcon process IDs to process tree, DNS, network and file activity, and logons ±1h when available.

## Notes / limitations

- Confirm event and field availability in the Event Data Dictionary; a missing event is not evidence of absence.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
