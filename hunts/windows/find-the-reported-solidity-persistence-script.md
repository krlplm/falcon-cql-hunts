# Find the reported Solidity persistence script

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261216-openvsx-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-16 |
| Report / topic | Unit 42 — Blockchain-Powered Malware: 16 Open VSX Extensions Turned Ethereum into C2 |
| Source | [Blockchain-Powered Malware: How 16 Open VSX Extensions Turned Ethereum into C2](https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/) (Unit 42, date not stated in source) · **CVE:** n/a |
| MITRE ATT&CK | T1059.007 JavaScript; T1547.001 Registry Run Keys / Startup Folder (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=ProcessRollup2` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | high |

## Description

If the Windows extension persistence runs, cscript may execute the reported solidity-compiler.js in Users Public solidity.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261216-openvsx-02
// TITLE     : Find the reported Solidity persistence script
// HYPOTHESIS: If the Windows extension persistence runs, cscript may execute the reported solidity-compiler.js in Users Public solidity.
// ATT&CK    : T1059.007 JavaScript; T1547.001 Registry Run Keys / Startup Folder (analyst-mapped)
// SOURCE    : https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope Windows script-host execution.
#event_simpleName=ProcessRollup2 event_platform=Win
// [2] Restrict to the reported script host.
| FileName=/^cscript[.]exe$/i
// [3] Match the report's script path without assuming a drive letter.
| regex(regex="[^A-Za-z0-9]Users[^A-Za-z0-9]Public[^A-Za-z0-9]solidity[^A-Za-z0-9]solidity-compiler[.]js([^A-Za-z0-9]|$)", field=CommandLine, flags="i")
// [4] Keep recent executions and enrich the tenant.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, FileName, ImageFileName, CommandLine, ParentBaseFileName, TargetProcessId, ParentProcessId, SHA256HashData], limit=10000)
```

## Tuning / false positives

- A benign or investigative copy of this exact path can match; verify the Run value and process ancestry.

## Validation

- In Falcon, run the event-type/platform scope alone over 1h and check `fieldset()` for the referenced fields; then test the full query and compare a known matching event if available.

## Triage / next pivots

- Pivot on `aid` and the process ID to the process tree; inspect DNS, network connections, file writes and logons around the event. For network or DNS events use `ContextProcessId` = `TargetProcessId` on the same `aid`.

## Notes / limitations

- The Run-key mapping describes the reported mechanism; this query detects script execution, not creation of the key. Other platforms and altered paths are not covered. Sensor coverage and field population vary; zero results do not establish absence.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
