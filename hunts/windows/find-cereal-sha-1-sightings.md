# Find Cereal SHA-1 sightings

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261112-cereal-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-12 |
| Report / topic | ESET — Exchange for breakfast: Turla’s Cereal tricks are not for kids |
| Source | [Exchange for breakfast: Turla’s Cereal tricks are not for kids](https://www.welivesecurity.com/en/eset-research/exchange-for-breakfast-turlas-cereal-tricks-are-not-for-kids/) (ESET, 2026-11-10) · **CVE:** n/a |
| MITRE ATT&CK | T1505 Server Software Component; T1114.002 Remote Email Collection (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=/^(ProcessRollup2\|ImageHash\|NewExecutableWritten\|PeFileWritten)$/`; policy/sensor dependencies noted inline. |
| Recommended window | 30d, in chunks |
| Query cost | low |
| Hit confidence | high for exact malicious hash; medium for other IOCs |

## Description

If known Cereal components were collected with SHA-1 telemetry, we expect a published hash match.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261112-cereal-01
// TITLE     : Find Cereal SHA-1 sightings
// HYPOTHESIS: If known Cereal components were collected with SHA-1 telemetry, we expect a published hash match.
// ATT&CK    : T1505 Server Software Component; T1114.002 Remote Email Collection
// SOURCE    : https://www.welivesecurity.com/en/eset-research/exchange-for-breakfast-turlas-cereal-tricks-are-not-for-kids/
// AUTHOR    : krlplm
// =====================================================================
// Scope sensor events before content filters.
// VERIFY FIELD: SHA1HashData† in Event Data Dictionary; no SHA-1 field is confirmed by the guide.
// TELEMETRY: Conditional template; never put these values in SHA256HashData.
#event_simpleName=/^(ProcessRollup2|ImageHash|NewExecutableWritten|PeFileWritten)$/
// All 18 hashes from the supplied ESET GitHub IoC table, lower-cased.
| in(field=SHA1HashData, values=["4a3c263977417fb6977b0e598c9e3bc5924f390c", "7742c6b0aaf114335cef7ebab11290cb18a0b8b3", "afe448dd95494cd14438f04f0c5f6b384664a3b7", "4a65040646e354303f067d47aa1c953d467f65cb", "d1e17520a2435edcdcc47f582381416fbdf75f94", "7ab784d0049890d9844aee7f214ba173e3cc23be", "5d80118b1ee974936322475f740ab3aeff70b8f3", "d51c58c2e95d4561848e0a5a8b9fb33c847c50a4", "5b94fe76ec4feb0b5cb6ea3bca4c48d2fe22597b", "1408a8f62b09a5ad0dff279b2878d8f59f70a330", "3d1a534ce0d0c293f62ece556cbc6d0728213104", "ad85fbf2cc879d4325bce1e6fb5f12ab59e3d387", "3ea03188dba8898d97e965732c1d6a68c5437edc", "3fba18af966deacf7ae09e4d4238952dd90a6d6f", "eb9ba1da5363f5d04e2f98673595fce93f39a78e", "0b4e4a1ce7fee91bfc62b2a2ec572c325642bb60", "a4e477ce257f2c635401ef554e05506c080967c0", "a5be8706032a0798fd63214a9f22efa6309355f5"], ignoreCase=true)
// Present stable evidence columns; ComputerName may be absent, so retain aid.
| table([@timestamp, aid, ComputerName, #event_simpleName, UserName, SHA1HashData, FileName, ImageFileName, TargetFileName, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Legitimate administration, testing or evidence collections may overlap; verify process, path, hash and timing before attribution. Add exclusions only after positive filters, using reviewed parent+image path or `aid`; no blanket exclusions supplied.

## Validation

- Not tenant-tested. Run the event/platform scope alone over 1h, append `| fieldset()`, and confirm input fields and collection volume. Restore filters incrementally; check a known retained IOC or safe historical behavior example. Confirm † schemas in the Event Data Dictionary before use. Check join/group truncation and the 1,000-row output cap; narrow or chunk the window if reached.

## Triage / next pivots

- Resolve event `ContextProcessId` to ProcessRollup2 `TargetProcessId` on the same `aid`. Inspect parent/child processes, DNS/network connections and file writes by that process; review host logons ±1h. For process hits, use `TargetProcessId` directly.

## Notes / limitations

- If SHA1HashData† is absent, use an inventory with actual file SHA-1 coverage; hashing a path string in CQL is not file hashing. In-memory components may generate no file hash event. Zero hits may reflect absent collection. Joins can miss starts outside the window and truncate subquery results; memory-only behavior can escape file/module telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
