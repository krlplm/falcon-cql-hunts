# Find OXLoader campaign hashes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261124-oxloader-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-24 |
| Report / topic | Malwarebytes — OXLoader abuses DLL hijacking to distribute different malware families |
| Source | [OXLoader abuses DLL hijacking to distribute different malware families](https://www.malwarebytes.com/blog/threat-intel/2026/11/oxloader-abuses-dll-hijacking-to-distribute-different-malware-families) (Malwarebytes, 2026-11-23) · **CVE:** n/a |
| MITRE ATT&CK | T1574.002 DLL Side-Loading; T1027 Obfuscated Files or Information (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2`, `ImageHash`, `NewExecutableWritten`, `PeFileWritten`, `NewScriptWritten` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | high |

## Description

If the reported OXLoader DLL, shellcode, loader or LOLD payload was recorded in file or module telemetry, its MD5 may match a reported hash.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261124-oxloader-01
// TITLE     : Find OXLoader campaign hashes
// HYPOTHESIS: If the reported OXLoader DLL, shellcode, loader or LOLD payload was recorded in file or module telemetry, its MD5 may match a reported hash.
// ATT&CK    : T1574.002 DLL Side-Loading; T1027 Obfuscated Files or Information (analyst-mapped)
// SOURCE    : https://www.malwarebytes.com/blog/threat-intel/2026/11/oxloader-abuses-dll-hijacking-to-distribute-different-malware-families
// AUTHOR    : krlplm
// =====================================================================
// Scope to executable, module and file-write events.
in(field=#event_simpleName, values=["ProcessRollup2","ImageHash","NewExecutableWritten","PeFileWritten","NewScriptWritten"])
| event_platform=Win
// Match the five reported MD5 values without altering their digits.
| in(field="MD5HashData", values=["AC8547F5AF42DC6932367EBCB162FB0E","A9D620B690F84D552986A4872D57849E","B97730BA59B158F400E67050406CB3EA","27b3fd4a4ac2c2f62f7b175ca904c8f7","5A0B0BAE87A464228398696517FCF6F5"], ignoreCase=true)
// Keep the event and relevant process identifiers.
| table([@timestamp, aid, ComputerName, #event_simpleName, FileName, ImageFileName, TargetFileName, MD5HashData, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Security tooling and malware analysis hosts may contain these samples.

## Validation

- Remove the hash filter and confirm MD5 coverage on each event type. Check syntax in Falcon over 1h and use `fieldset()` to confirm fields.

## Triage / next pivots

- Pivot to process tree, module loads, file writes and network by aid and process ID; review logons ±1h.

## Notes / limitations

- In-memory shellcode and non-executable manifest files may never produce a matching hash event.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
