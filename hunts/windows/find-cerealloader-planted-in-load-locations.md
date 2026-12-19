# Find CerealLoader planted in load locations

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261112-cereal-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-12 |
| Report / topic | ESET — Exchange for breakfast: Turla’s Cereal tricks are not for kids |
| Source | [Exchange for breakfast: Turla’s Cereal tricks are not for kids](https://www.welivesecurity.com/en/eset-research/exchange-for-breakfast-turlas-cereal-tricks-are-not-for-kids/) (ESET, 2026-11-10) · **CVE:** n/a |
| MITRE ATT&CK | T1574.001 DLL Search Order Hijacking; T1505 Server Software Component (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=/^(NewExecutableWritten\|PeFileWritten)$/`; ProcessRollup2 for attribution; policy/sensor dependencies noted inline. |
| Recommended window | 24h initially; widen to 7d |
| Query cost | medium |
| Hit confidence | medium for triage; low for campaign attribution |

## Description

If Turla planted CerealLoader in its reported locations, we expect wbem DLL writes or non-ngen writes of Exchange native images.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261112-cereal-02
// TITLE     : Find CerealLoader planted in load locations
// HYPOTHESIS: If Turla planted CerealLoader in its reported locations, we expect wbem DLL writes or non-ngen writes of Exchange native images.
// ATT&CK    : T1574.001 DLL Search Order Hijacking; T1505 Server Software Component
// SOURCE    : https://www.welivesecurity.com/en/eset-research/exchange-for-breakfast-turlas-cereal-tricks-are-not-for-kids/
// AUTHOR    : krlplm
// =====================================================================
// Scope sensor events before content filters.
#event_simpleName=/^(NewExecutableWritten|PeFileWritten)$/ event_platform=Win
// One loader-planting hypothesis, two documented placement routes; cache structure is a behavioral pattern.
| case {
    TargetFileName=/\\Windows\\System32\\wbem\\(ncobjapi|wbemcomn)\.dll$/i | placement := "wbem";
    TargetFileName=/\\(Microsoft\.NET|assembly)\\.*NativeImages[^\\]*\\.*(Microsoft\.Exchange\.[^\\]+\.ni\.(dll|exe)|EdgeTransport\.ni\.exe)$/i | placement := "native cache";
    *;
  }
// Shrink before resolving the writer.
| placement=*
// Left join retains visibility gaps rather than hiding suspicious writes.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[ComputerName, UserName, FileName, CommandLine], mode=left)
// Exclude ngen only for cache writes, not the wbem branch; explicitly label unknown writers.
| case {
    placement="wbem" | evidence := "wbem placement";
    placement="native cache" FileName=* FileName!=/^ngen\.exe$/i | evidence := "non-ngen writer";
    placement="native cache" FileName!=* | evidence := "unknown writer";
    *;
  }
// Unknown writer is not asserted to be non-ngen.
| evidence=*
// Present stable evidence columns; ComputerName may be absent, so retain aid.
| table([@timestamp, aid, ComputerName, UserName, placement, evidence, TargetFileName, FileName, CommandLine, ContextProcessId, SHA256HashData], limit=1000)
```

## Tuning / false positives

- Windows servicing replaces wbem files; Exchange updates and legitimate cache generation can overlap. Add exclusions only after positive filters, using reviewed parent+image path or `aid`; no blanket exclusions supplied.

## Validation

- Not tenant-tested. Run the event/platform scope alone over 1h, append `| fieldset()`, and confirm input fields and collection volume. Restore filters incrementally; check a known retained IOC or safe historical behavior example. Confirm † schemas in the Event Data Dictionary before use. Check join/group truncation and the 1,000-row output cap; narrow or chunk the window if reached.

## Triage / next pivots

- Resolve event `ContextProcessId` to ProcessRollup2 `TargetProcessId` on the same `aid`. Inspect parent/child processes, DNS/network connections and file writes by that process; review host logons ±1h. For process hits, use `TargetProcessId` directly.

## Notes / limitations

- NativeImages cache matching uses analyst path structure, with literal Exchange file-name families from the report. Correlate cache writes with Exchange service loads. Normal ngen activity is excluded only when positively attributed. Zero hits may reflect absent collection. Joins can miss starts outside the window and truncate subquery results; memory-only behavior can escape file/module telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
