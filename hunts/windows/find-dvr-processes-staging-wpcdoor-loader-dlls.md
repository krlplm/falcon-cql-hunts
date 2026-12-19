# Find DVR processes staging Wpcdoor loader DLLs

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261112-wpcdoor-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-12 |
| Report / topic | ASEC — Analysis of Wpcdoor Attack Cases Spread via Korea-Based DVR Management Software |
| Source | [Analysis of Wpcdoor Attack Cases Spread via Korea-Based DVR Management Software](https://asec.ahnlab.com/en/96477/) (ASEC, 2026-11-06) · **CVE:** n/a |
| MITRE ATT&CK | T1574.002 DLL Side-Loading; T1105 Ingress Tool Transfer (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=/^(NewExecutableWritten\|PeFileWritten)$/`; ProcessRollup2 for attribution; policy/sensor dependencies noted inline. |
| Recommended window | 24h initially; widen to 7d |
| Query cost | medium |
| Hit confidence | medium for triage; low for campaign attribution |

## Description

If the DVR software initiated Wpcdoor installation, we expect source-named processes writing the reported loader DLL paths.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261112-wpcdoor-02
// TITLE     : Find DVR processes staging Wpcdoor loader DLLs
// HYPOTHESIS: If the DVR software initiated Wpcdoor installation, we expect source-named processes writing the reported loader DLL paths.
// ATT&CK    : T1574.002 DLL Side-Loading; T1105 Ingress Tool Transfer
// SOURCE    : https://asec.ahnlab.com/en/96477/
// AUTHOR    : krlplm
// =====================================================================
// Scope sensor events before content filters.
#event_simpleName=/^(NewExecutableWritten|PeFileWritten)$/ event_platform=Win
// Tail-match reported staging paths to accommodate device paths.
| (TargetFileName=/\\CMS\\RemoteSetup\\iphlpapi\.dll$/i OR TargetFileName=/\\Microsoft\\WpcMon\\samcli\.dll$/i)
// Only process basenames literally present in the source; attribute the actual writer.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win FileName=/^(CMS|rs\.win32|WpcMon)\.exe$/i}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[ComputerName, UserName, FileName, CommandLine], mode=inner)
// Present stable evidence columns; ComputerName may be absent, so retain aid.
| table([@timestamp, aid, ComputerName, UserName, FileName, CommandLine, TargetFileName, SHA256HashData, ContextProcessId], limit=1000)
```

## Tuning / false positives

- CMS updates and legitimate dependencies can overlap; inspect DLL signatures, directory and subsequent loads. Add exclusions only after positive filters, using reviewed parent+image path or `aid`; no blanket exclusions supplied.

## Validation

- Not tenant-tested. Run the event/platform scope alone over 1h, append `| fieldset()`, and confirm input fields and collection volume. Restore filters incrementally; check a known retained IOC or safe historical behavior example. Confirm † schemas in the Event Data Dictionary before use. Check join/group truncation and the 1,000-row output cap; narrow or chunk the window if reached.

## Triage / next pivots

- Resolve event `ContextProcessId` to ProcessRollup2 `TargetProcessId` on the same `aid`. Inspect parent/child processes, DNS/network connections and file writes by that process; review host logons ±1h. For process hits, use `TargetProcessId` directly.

## Notes / limitations

- Source reports CMS.exe generating iphlpapi.dll and rs.win32.exe staging WpcMon.exe/samcli.dll. It does not name spawned shells, so no invented shell chain is used. Pivot ImageHash for rs.win32.exe loading IPHLPAPI.DLL and WpcMon.exe loading samcli.dll. Wpcdoor itself executes in memory. Zero hits may reflect absent collection. Joins can miss starts outside the window and truncate subquery results; memory-only behavior can escape file/module telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
