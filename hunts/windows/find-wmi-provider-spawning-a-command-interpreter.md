# Find WMI provider spawning a command interpreter

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261216-booba-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-16 |
| Report / topic | Unit 42 — Booba Project: A New Extortion Group Targeting Healthcare |
| Source | [Booba Project: A New Extortion Group Targeting Healthcare](https://unit42.paloaltonetworks.com/booba-project-extortion/) (Unit 42, 2026-12-14) · **CVE:** n/a |
| MITRE ATT&CK | T1047 Windows Management Instrumentation; T1021 Remote Services (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If Booba operators use WMI to execute commands during lateral movement, a target may record a WMI provider spawning a command interpreter.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261216-booba-01
// TITLE     : Find WMI provider spawning a command interpreter
// HYPOTHESIS: If Booba operators use WMI to execute commands during lateral movement, a target may record a WMI provider spawning a command interpreter.
// ATT&CK    : T1047 Windows Management Instrumentation; T1021 Remote Services (analyst-mapped)
// SOURCE    : https://unit42.paloaltonetworks.com/booba-project-extortion/
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope Windows process starts from the WMI provider.
#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^wmiprvse[.]exe$/i
// [2] Behavioral interpreter list, not report IOCs; target-side WMI may launch other binaries.
| in(field="FileName", values=["cmd.exe","powershell.exe","pwsh.exe"], ignoreCase=true)
// [3] Keep recent events and enrich the tenant for investigation.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, FileName, ImageFileName, CommandLine, ParentBaseFileName, TargetProcessId, ParentProcessId, SHA256HashData], limit=10000)
```

## Tuning / false positives

- WMI is common in endpoint management. After investigating, exclude only approved parent and image-path combinations; scope by host group if volume is high.

## Validation

- In Falcon, run the event-type/platform scope alone over 1h and check `fieldset()` for the referenced fields; then test the full query and compare a known matching event if available.

## Triage / next pivots

- Pivot on `aid` and the process ID to the process tree; inspect DNS, network connections, file writes and logons around the event. For network or DNS events use `ContextProcessId` = `TargetProcessId` on the same `aid`.

## Notes / limitations

- This detects a broad WMI execution pattern, not proof of remote origin or Booba attribution. The report does not provide a distinctive WMI command. Sensor coverage and field population vary; zero results do not establish absence.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
