# Find extracted executable launches

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261024-darkcaracal-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-24 |
| Report / topic | MalwareTips — Dark Caracal |
| Source | [GoCaracal and Bandook guide](https://malwaretips.com/blogs/dark-caracal-malware-gocaracal-bandook-removal-guide/) (2026-10-23) · **CVE:** n/a |
| MITRE ATT&CK | T1204.002 Malicious File (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 24h–7d |
| Query cost | low |
| Hit confidence | low |

## Description

If the archive lure succeeds, Explorer/browser may launch an EXE from Downloads or Temp.

## Query

```cql
// HUNT-ID: CTI-20261024-darkcaracal-01
// TITLE: Find extracted executable launches
// HYPOTHESIS: If the archive lure succeeds, Explorer/browser may launch an EXE from Downloads or Temp.
// ATT&CK: T1204.002
// SOURCE: https://malwaretips.com/blogs/dark-caracal-malware-gocaracal-bandook-removal-guide/
// AUTHOR    : krlplm
#event_simpleName=ProcessRollup2 event_platform=Win // User execution.
| ParentBaseFileName=/^(explorer|chrome|msedge|firefox)\.exe$/i // Behavioral launchers, not IOCs.
| FileName=/\.exe$/i // Payload candidate.
| ImageFileName=/\\(Downloads|Temp)\\.+\.exe$/i // Behavioral staging paths, not IOCs.
| table([@timestamp, aid, ComputerName, UserName, TargetProcessId, ParentProcessId, ImageFileName, SHA256HashData], limit=500) // Keep evidence.
```

## Tuning / false positives

- Installers/portable tools are common.

## Validation

- Drop narrowing filters; check event controls and `fieldset()` over 1h in Falcon.

## Triage / next pivots

- Check preceding SVG download/open and archive extraction in browser/file evidence.

## Notes / limitations

- No source IOCs; query does not establish SVG timing or Ethereum use.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
