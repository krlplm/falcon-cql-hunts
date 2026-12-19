# Detect CrossWeb EX spawning fsquirt

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261022-flashhole-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-22 |
| Report / topic | Securelist — Lazarus Operation FlashHole |
| Source | [Securelist — Operation FlashHole: Lazarus breaks security, defies control](https://securelist.com/lazarus-operation-flashhole/121541/) (source snapshot dated ; publication date not asserted) · **CVE:** n/a |
| MITRE ATT&CK | T1055 Process Injection (analyst-mapped; lineage is a precursor) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d; expand to 30d/history after baseline |
| Query cost | low |
| Hit confidence | medium |

## Description

If the reported initial chain occurs, CrossWeb EX may spawn fsquirt.exe as an injected TechHub host.

## Query

```cql
// HUNT-ID: CTI-20261022-flashhole-03
// TITLE: Detect CrossWeb EX spawning fsquirt
// HYPOTHESIS: If the reported initial chain occurs, CrossWeb EX may spawn fsquirt.exe as an injected TechHub host.
// ATT&CK: T1055
// SOURCE: https://securelist.com/lazarus-operation-flashhole/121541/
// AUTHOR    : krlplm
// Initial infection chain reported by Securelist.
#event_simpleName=ProcessRollup2 event_platform=Win
// Reported parent; no installation drive assumption.
| ParentBaseFileName=/^INISAFECrossWebEXSvc\.exe$/i
// Legitimate binary used as the reported shellcode host.
| FileName=/^fsquirt\.exe$/i
// Integrity is supporting context; retain lower-integrity hits too.
| table([@timestamp, aid, ComputerName, UserName, IntegrityLevel, ParentBaseFileName, FileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- Check authorized CrossWeb workflows and binary paths before attributing the lineage to Lazarus.

## Validation

- In Falcon over 1h, remove matching filters to confirm event coverage; inspect `fieldset()` for referenced fields and validate with an approved lab reproduction. Not executed against Falcon; static offline review only.

## Triage / next pivots

- Pivot to ProcessRollup2 on aid + TargetProcessId (file/network ContextProcessId), inspect parent and children, DNS/network and file activity, and host logons ±1h.

## Notes / limitations

- Source reports high-integrity execution/injection but the initial abuse method remains unclear. This detects lineage, not injection. Persistence pivots include the reported Windows\System32\RasConv\ImeBroker.exe -TimeBroker and RasConv\mscoree.dll module loads. Native in-memory recon may not spawn tools.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
