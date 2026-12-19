# Sweep FlashHole payload MD5s

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261022-flashhole-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-22 |
| Report / topic | Securelist — Lazarus Operation FlashHole |
| Source | [Securelist — Operation FlashHole: Lazarus breaks security, defies control](https://securelist.com/lazarus-operation-flashhole/121541/) (source snapshot dated ; publication date not asserted) · **CVE:** n/a |
| MITRE ATT&CK | T1574.002 DLL Side-Loading (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2`, `ImageHash` |
| Recommended window | 30d; extend to retained campaign history |
| Query cost | low |
| Hit confidence | high |

## Description

If known FlashHole payloads execute or load, their MD5s may appear in process or module hash telemetry.

## Query

```cql
// HUNT-ID: CTI-20261022-flashhole-01
// TITLE: Sweep FlashHole payload MD5s
// HYPOTHESIS: If known FlashHole payloads execute or load, their MD5s may appear in process or module hash telemetry.
// ATT&CK: T1574.002
// SOURCE: https://securelist.com/lazarus-operation-flashhole/121541/
// AUTHOR    : krlplm
// Module coverage matters: most reported payloads are DLLs.
#event_simpleName=/^(ProcessRollup2|ImageHash)$/ event_platform=Win
// Securelist File hashes: six TouchShift mscoree.dll and one liblzma.dll.
| in(field=MD5HashData, values=["ec84d6cb2ae7974767aedac246b50a3e","a28cba214058fcae2883d8cffc883abd","c105d6b16f544582772de0159f24c00a","2f8475a90a25624ed02f1d18d4e6d65d","676fabe30a28b53925fba98e34b35986","b4a7eff35f048f06fb0a2d7631f23a7d","ff07641dc56914dd90ee0bd7404d7ad7"], ignoreCase=true)
// Keep both identifiers because event schemas differ.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, ImageFileName, MD5HashData, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Investigate exact matches and confirm the file/hash independently; do not exclude legitimate-looking DLL names.

## Validation

- In Falcon over 1h, remove matching filters to confirm event coverage; inspect `fieldset()` for referenced fields and validate with an approved lab reproduction. Not executed against Falcon; static offline review only.

## Triage / next pivots

- Pivot to ProcessRollup2 on aid + TargetProcessId (file/network ContextProcessId), inspect parent and children, DNS/network and file activity, and host logons ±1h.

## Notes / limitations

- Use MD5HashData for these MD5s, never SHA256HashData or crypto:md5() on strings. Module/hash availability varies. Modified samples and memory-only payloads can evade this sweep.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
