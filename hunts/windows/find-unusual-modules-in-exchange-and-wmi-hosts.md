# Find unusual modules in Exchange and WMI hosts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261112-cereal-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-12 |
| Report / topic | ESET — Exchange for breakfast: Turla’s Cereal tricks are not for kids |
| Source | [Exchange for breakfast: Turla’s Cereal tricks are not for kids](https://www.welivesecurity.com/en/eset-research/exchange-for-breakfast-turlas-cereal-tricks-are-not-for-kids/) (ESET, 2026-11-10) · **CVE:** n/a |
| MITRE ATT&CK | T1574.001 DLL Search Order Hijacking; T1055 Process Injection; T1114.002 Remote Email Collection; T1505 Server Software Component (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=ImageHash`; ProcessRollup2 for attribution; policy/sensor dependencies noted inline. |
| Recommended window | 24h initially; widen to 7d |
| Query cost | medium |
| Hit confidence | medium for triage; low for campaign attribution |

## Description

If Cereal used its reported loader routes, we expect unusual Exchange modules or wbem DLL loads in WMI/service hosts.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261112-cereal-03
// TITLE     : Find unusual modules in Exchange and WMI hosts
// HYPOTHESIS: If Cereal used its reported loader routes, we expect unusual Exchange modules or wbem DLL loads in WMI/service hosts.
// ATT&CK    : T1574.001 DLL Search Order Hijacking; T1055 Process Injection; T1114.002 Remote Email Collection; T1505 Server Software Component
// SOURCE    : https://www.welivesecurity.com/en/eset-research/exchange-for-breakfast-turlas-cereal-tricks-are-not-for-kids/
// AUTHOR    : krlplm
// =====================================================================
// Scope sensor events before content filters.
#event_simpleName=ImageHash event_platform=Win
// Writable paths are behavioral scope, not new IOCs; wbem basenames are source artifacts.
| (ImageFileName=/\\Windows\\System32\\wbem\\(ncobjapi|wbemcomn)\.dll$/i OR ImageFileName=/\\(Users|ProgramData|Windows\\Temp)\\/i)
// Preserve module identity before attributing its host process.
| rename(field=ImageFileName, as=ModulePath)
// Stable process-key join at top level; no subquery inside a case branch.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win FileName=/^(EdgeTransport|WmiPrvSE|svchost)\.exe$/i}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[ComputerName, UserName, FileName, CommandLine], mode=inner)
// Couple each path pattern to the appropriate host.
| case {
    FileName=/^(WmiPrvSE|svchost)\.exe$/i ModulePath=/\\Windows\\System32\\wbem\\(ncobjapi|wbemcomn)\.dll$/i | reason := "wbem loader candidate";
    FileName=/^EdgeTransport\.exe$/i ModulePath=/\\(Users|ProgramData|Windows\\Temp)\\/i | reason := "unusual Exchange module";
    *;
  }
// Keep only corresponding module/host pairs.
| reason=*
// Present stable evidence columns; ComputerName may be absent, so retain aid.
| table([@timestamp, aid, ComputerName, UserName, FileName, CommandLine, ModulePath, SHA256HashData, ContextProcessId, reason], limit=1000)
```

## Tuning / false positives

- Legitimate wbem DLLs and Exchange plugins can match; baseline module path+hash and verify signer. Add exclusions only after positive filters, using reviewed parent+image path or `aid`; no blanket exclusions supplied.

## Validation

- Not tenant-tested. Run the event/platform scope alone over 1h, append `| fieldset()`, and confirm input fields and collection volume. Restore filters incrementally; check a known retained IOC or safe historical behavior example. Confirm † schemas in the Event Data Dictionary before use. Check join/group truncation and the 1,000-row output cap; narrow or chunk the window if reached.

## Triage / next pivots

- Resolve event `ContextProcessId` to ProcessRollup2 `TargetProcessId` on the same `aid`. Inspect parent/child processes, DNS/network connections and file writes by that process; review host logons ±1h. For process hits, use `TargetProcessId` directly.

## Notes / limitations

- Unusual-path proxy only; signature status is not confirmed in ImageHash. Verify signatures outside this query. Module loads do not prove injection or email interception; memory-only CerealBox can bypass these events. ATT&CK mappings describe campaign context. Zero hits may reflect absent collection. Joins can miss starts outside the window and truncate subquery results; memory-only behavior can escape file/module telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
