# Find Antino diagnostic persistence staging

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261112-falcon-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-12 |
| Report / topic | Unit 42 — The XG Files: Falcon C2 Flying Under The (Browser) Radar |
| Source | [The XG Files: Falcon C2 Flying Under The (Browser) Radar](https://unit42.paloaltonetworks.com/falcon-c2-browser-compromise/) (Unit 42, 2026-11-11) · **CVE:** n/a |
| MITRE ATT&CK | T1547.001 Registry Run Keys / Startup Folder; T1059.001 PowerShell (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=/^(NewScriptWritten\|NewExecutableWritten\|PeFileWritten\|FileCreateInfo)$/`; policy/sensor dependencies noted inline. |
| Recommended window | 24h initially; widen to 7d |
| Query cost | low |
| Hit confidence | medium for triage; low for campaign attribution |

## Description

If Antino staged its documented diagnostic-host persistence, we expect the SDIAG result.ps1 answer-file artifact.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261112-falcon-04
// TITLE     : Find Antino diagnostic persistence staging
// HYPOTHESIS: If Antino staged its documented diagnostic-host persistence, we expect the SDIAG result.ps1 answer-file artifact.
// ATT&CK    : T1547.001 Registry Run Keys / Startup Folder; T1059.001 PowerShell
// SOURCE    : https://unit42.paloaltonetworks.com/falcon-c2-browser-compromise/
// AUTHOR    : krlplm
// =====================================================================
// Scope sensor events before content filters.
// VERIFY FIELD: FileCreateInfo† in Event Data Dictionary.
// TELEMETRY: Script/file creation coverage is policy dependent.
#event_simpleName=/^(NewScriptWritten|NewExecutableWritten|PeFileWritten|FileCreateInfo)$/ event_platform=Win
// Reported answer-file tail works with device or drive paths.
| TargetFileName=/\\SDIAG_[^\\]+\\result\\result\.ps1$/i
// Present stable evidence columns; ComputerName may be absent, so retain aid.
| table([@timestamp, aid, ComputerName, TargetFileName, ContextProcessId, SHA256HashData], limit=1000)
```

## Tuning / false positives

- Windows diagnostic troubleshooting can create similar artifacts; require adjacent Antino evidence. Add exclusions only after positive filters, using reviewed parent+image path or `aid`; no blanket exclusions supplied.

## Validation

- Not tenant-tested. Run the event/platform scope alone over 1h, append `| fieldset()`, and confirm input fields and collection volume. Restore filters incrementally; check a known retained IOC or safe historical behavior example. Confirm † schemas in the Event Data Dictionary before use. Check join/group truncation and the 1,000-row output cap; narrow or chunk the window if reached.

## Triage / next pivots

- Resolve event `ContextProcessId` to ProcessRollup2 `TargetProcessId` on the same `aid`. Inspect parent/child processes, DNS/network connections and file writes by that process; review host logons ±1h. For process hits, use `TargetProcessId` directly.

## Notes / limitations

- A chain artifact, not proof of the entire execution chain. Correlate fake Flash execution (Adobe_installer.exe / flashcenter_pp_ax_install_en.exe), Windows GatherOSStateKit staging, sdiagnhost.exe and AsepValueUpdate Run-key writes. Old DllSafeCheck64.dll sideloading is not assumed in the current sample. Zero hits may reflect absent collection. Joins can miss starts outside the window and truncate subquery results; memory-only behavior can escape file/module telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
