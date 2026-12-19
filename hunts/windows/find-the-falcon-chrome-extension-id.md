# Find the Falcon Chrome extension ID

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261112-falcon-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-12 |
| Report / topic | Unit 42 — The XG Files: Falcon C2 Flying Under The (Browser) Radar |
| Source | [The XG Files: Falcon C2 Flying Under The (Browser) Radar](https://unit42.paloaltonetworks.com/falcon-c2-browser-compromise/) (Unit 42, 2026-11-11) · **CVE:** n/a |
| MITRE ATT&CK | T1176.001 Browser Extensions (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=/^(ProcessRollup2\|NewExecutableWritten\|PeFileWritten\|NewScriptWritten\|FileCreateInfo)$/`; policy/sensor dependencies noted inline. |
| Recommended window | 24h initially; widen to 7d |
| Query cost | low |
| Hit confidence | medium for triage; low for campaign attribution |

## Description

If the published Chrome extension was installed or loaded, we expect its ID in a path or command line.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261112-falcon-03
// TITLE     : Find the Falcon Chrome extension ID
// HYPOTHESIS: If the published Chrome extension was installed or loaded, we expect its ID in a path or command line.
// ATT&CK    : T1176.001 Browser Extensions
// SOURCE    : https://unit42.paloaltonetworks.com/falcon-c2-browser-compromise/
// AUTHOR    : krlplm
// =====================================================================
// Scope sensor events before content filters.
// TELEMETRY: FileCreateInfo† is sensor/policy dependent.
// VERIFY FIELD: FileCreateInfo.TargetFileName and extension-path/CommandLine representation in Event Data Dictionary.
#event_simpleName=/^(ProcessRollup2|NewExecutableWritten|PeFileWritten|NewScriptWritten|FileCreateInfo)$/ event_platform=Win
// Behavioral/IOC hybrid: tag independent ID evidence, without requiring a particular writer.
| case {
    CommandLine=/mbidcmlcbgbphpoacojjbmfpohcimjji/i | evidence := "ID in command";
    TargetFileName=/[\\\/]mbidcmlcbgbphpoacojjbmfpohcimjji([\\\/]|$)/i | evidence := "ID in path";
    *;
  }
// Keep only tagged sightings.
| evidence=*
// Present stable evidence columns; ComputerName may be absent, so retain aid.
| table([@timestamp, aid, ComputerName, #event_simpleName, UserName, evidence, FileName, CommandLine, TargetFileName, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Legitimate administration, testing or evidence collections may overlap; verify process, path, hash and timing before attribution. Add exclusions only after positive filters, using reviewed parent+image path or `aid`; no blanket exclusions supplied.

## Validation

- Not tenant-tested. Run the event/platform scope alone over 1h, append `| fieldset()`, and confirm input fields and collection volume. Restore filters incrementally; check a known retained IOC or safe historical behavior example. Confirm † schemas in the Event Data Dictionary before use. Check join/group truncation and the 1,000-row output cap; narrow or chunk the window if reached.

## Triage / next pivots

- Resolve event `ContextProcessId` to ProcessRollup2 `TargetProcessId` on the same `aid`. Inspect parent/child processes, DNS/network connections and file writes by that process; review host logons ±1h. For process hits, use `TargetProcessId` directly.

## Notes / limitations

- Review Extensions-folder writes and Chrome launch commands. --load-extension is a generic pivot, not a documented exact deployment command. Developer-mode paths may lack the ID; article says deployment tooling was not recovered. Zero hits may reflect absent collection. Joins can miss starts outside the window and truncate subquery results; memory-only behavior can escape file/module telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
