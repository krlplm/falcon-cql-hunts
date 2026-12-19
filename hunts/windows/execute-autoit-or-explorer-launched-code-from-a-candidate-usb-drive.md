# Execute AutoIt or Explorer-launched code from a candidate USB drive

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261117-retadup-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-17 |
| Report / topic | Kaspersky — Retadup revives from USB drives and downloads CoffeeLoader |
| Source | [The Retadup worm revives from old USB drives to download CoffeeLoader](https://www.kaspersky.com/blog/retadup-worm-resurrected-brings-coffeeloader-infections/56677/) (Kaspersky, 2026-11-16) · **CVE:** n/a |
| MITRE ATT&CK | T1091 Replication Through Removable Media; T1204.002 Malicious File; T1059.010 AutoHotKey & AutoIT (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=ProcessRollup2`; drive inventory and LNK artifacts for confirmation |
| Recommended window | 7d; begin 24h |
| Query cost | medium |
| Hit confidence | low until USB/LNK provenance is confirmed |

## Description

If a Retadup-style shortcut launches removable-media code, Falcon may show AutoIt drive arguments or Explorer-parented non-system-drive execution.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261117-retadup-02
// TITLE     : Execute AutoIt or Explorer-launched code from a candidate USB drive
// HYPOTHESIS: If a Retadup-style shortcut launches removable-media code, Falcon may show AutoIt drive arguments or Explorer-parented non-system-drive execution.
// ATT&CK    : T1091 Replication Through Removable Media; T1204.002 Malicious File; T1059.010 AutoHotKey & AutoIT (analyst-mapped)
// SOURCE    : https://www.kaspersky.com/blog/retadup-worm-resurrected-brings-coffeeloader-infections/56677/
// AUTHOR    : krlplm
// =====================================================================
#event_simpleName=ProcessRollup2 event_platform=Win // Restrict to Windows execution telemetry.
// VERIFY FIELD: ImageFileName/CommandLine drive-letter representation and removable-drive classification† in Event Data Dictionary and drive inventory; D-Z is a heuristic assuming system drive C.
| case { // Generic interpreter and Explorer patterns are behavioral, not report filenames.
    FileName=/^AutoIt3(_x64)?\.exe$/i CommandLine=/(^|["\s])[d-z]:\\/i | execution := "AutoIt candidate-drive argument";
    // Review fix: ImageFileName is a \Device\HarddiskVolumeN path, so drive letters are matched on CommandLine only (guide: never anchor on drive letters).
    ParentBaseFileName=/^explorer\.exe$/i CommandLine=/(^|["\s])[d-z]:\\/i | execution := "Explorer candidate-drive argument";
    *;
  }
| execution=* // Keep potential USB launches for provenance review.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ParentProcessId, FileName, ImageFileName, CommandLine, TargetProcessId, SHA256HashData, execution], limit=1000) // Preserve identity without inventing a compiled AutoIt basename.
```

## Tuning / false positives

- Secondary fixed disks, shares and approved portable software match. Resolve drive type at execution time; substitute inventory-backed removable mappings per aid.

## Validation

- Remove case/execution stages and inspect fieldset(). Confirm drive representation on an authorized test host; test both interpreter and renamed executable cases.

## Triage / next pivots

- Inspect actual LNK target/arguments and Explorer ancestry; confirm removable-media provenance, hidden copies and subsequent C2/download/persistence activity.

## Notes / limitations

- Explorer parent is consistent with LNK activation, but does not prove it. Compiled AutoIt may have any name and is covered only by Explorer/drive branches. Device-path-only images require inventory mapping; HarddiskVolumeN does not reliably identify USB. Shortcut execution often leaves no .lnk argument. T1564.001 hidden files requires attribute/artifact inspection.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
