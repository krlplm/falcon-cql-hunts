# Find mass .citrus file renames

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261112-citrus-05` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-12 |
| Report / topic | Securelist — Citrus Ransomware: VLESS for traffic, Sn00py for encryption, and LLMs lending a hand |
| Source | [Citrus Ransomware: VLESS for traffic, Sn00py for encryption, and LLMs lending a hand](https://securelist.com/citrus-ransomware/121879/) (Securelist, 2026-11-11) · **CVE:** n/a |
| MITRE ATT&CK | T1486 Data Encrypted for Impact (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=FileRenameInfo`; policy/sensor dependencies noted inline. |
| Recommended window | 24h initially; widen to 7d |
| Query cost | medium |
| Hit confidence | medium for triage; low for campaign attribution |

## Description

If Sn00py encrypted files in bulk, we expect many distinct rename destinations ending in .citrus per process within five minutes.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261112-citrus-05
// TITLE     : Find mass .citrus file renames
// HYPOTHESIS: If Sn00py encrypted files in bulk, we expect many distinct rename destinations ending in .citrus per process within five minutes.
// ATT&CK    : T1486 Data Encrypted for Impact
// SOURCE    : https://securelist.com/citrus-ransomware/121879/
// AUTHOR    : krlplm
// =====================================================================
// Scope sensor events before content filters.
// VERIFY FIELD: FileRenameInfo†, TargetFileName† as post-rename destination and ContextProcessId in Event Data Dictionary.
// TELEMETRY: Conditional schema template; rename telemetry is not confirmed by this guide.
#event_simpleName=FileRenameInfo event_platform=Win
// Reported encrypted suffix; works on local and share paths.
| TargetFileName=/\.citrus$/i
// Five-minute bucket bounds burst counting.
| win := @timestamp - (@timestamp % 300000)
// Count distinct destinations rather than duplicate notifications.
| groupBy([aid, ContextProcessId, win], function=[count(TargetFileName, distinct=true, as=files), collect([ComputerName, TargetFileName], limit=10, separator=" | ")], limit=max)
// Analyst threshold; tune to baseline and account for bucket-boundary splits.
| files >= 20
// Retain the process key and sample destinations for triage.
| table([aid, ComputerName, ContextProcessId, win, files, TargetFileName], limit=1000)
```

## Tuning / false positives

- Test encryptors and evidence restores may match; tune 20 destinations / 5 minutes. Add exclusions only after positive filters, using reviewed parent+image path or `aid`; no blanket exclusions supplied.

## Validation

- Not tenant-tested. Run the event/platform scope alone over 1h, append `| fieldset()`, and confirm input fields and collection volume. Restore filters incrementally; check a known retained IOC or safe historical behavior example. Confirm † schemas in the Event Data Dictionary before use. Check join/group truncation and the 1,000-row output cap; narrow or chunk the window if reached.

## Triage / next pivots

- Resolve event `ContextProcessId` to ProcessRollup2 `TargetProcessId` on the same `aid`. Inspect parent/child processes, DNS/network connections and file writes by that process; review host logons ±1h. For process hits, use `TargetProcessId` directly.

## Notes / limitations

- Do not run as a confirmed tenant query until dictionary validation. If rename events are absent use file-server audit/USN data; file-creation events alone do not prove renames. For share pivots accept both \Device\Mup\server\share and standard UNC representations. Zero hits may reflect absent collection. Joins can miss starts outside the window and truncate subquery results; memory-only behavior can escape file/module telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
