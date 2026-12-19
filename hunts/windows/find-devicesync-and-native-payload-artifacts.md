# Find DeviceSync and native payload artifacts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261204-softwareok-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-04 |
| Report / topic | Microsoft Threat Intelligence — Unpacking the SoftwareOK attack chain |
| Source | [Microsoft Threat Intelligence — Unpacking the SoftwareOK attack chain](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) (Microsoft Threat Intelligence, published 2 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1059.006 Python; T1547.001 Registry Run Keys; T1053.005 Scheduled Task |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2, AsepValueUpdate, RegGenericValueUpdate, ScheduledTaskRegistered, file-write events |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If the reported SoftwareOK payload is installed, its Python scripts, DeviceSync path, Run value, scheduled task or native payload paths may appear in endpoint telemetry.

## Query

```cql
// HUNT-ID: CTI-20261204-softwareok-03
// TITLE: Find DeviceSync and native payload artifacts
// HYPOTHESIS: If the reported SoftwareOK payload is installed, its Python scripts, DeviceSync path, Run value, scheduled task or native payload paths may appear in endpoint telemetry.
// ATT&CK: T1059.006 Python; T1547.001 Registry Run Keys; T1053.005 Scheduled Task
// SOURCE: https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
// AUTHOR    : krlplm
// TELEMETRY: Registry, task and file-write coverage depend on sensor policy.
in(field=#event_simpleName, values=["ProcessRollup2","AsepValueUpdate","RegGenericValueUpdate","ScheduledTaskRegistered","NewExecutableWritten","PeFileWritten","NewScriptWritten"])
| event_platform=Win
| case {
    #event_simpleName=ProcessRollup2 FileName=/^pythonw?\.exe$/i ImageFileName=/\\ProgramData\\Microsoft\\DeviceSync\\/i | hit := "python-path";
    #event_simpleName=ProcessRollup2 CommandLine=/(py_client_b2_dll\.py|py_client_dsv2\.py)/i | hit := "script";
    // Review fix: Run values can also arrive as RegGenericValueUpdate; schtasks/reg command lines catch creation when task/registry events are absent.
    #event_simpleName=/^(AsepValueUpdate|RegGenericValueUpdate)$/ RegValueName=/^DeviceSyncUpdate_b2$/i | hit := "run-value";
    #event_simpleName=ProcessRollup2 CommandLine=/(MicrosoftEdge_dcntel|DeviceSyncUpdate_b2)/i | hit := "persistence-command";
    #event_simpleName=ScheduledTaskRegistered TaskName=/\\UPnp\\MicrosoftEdge_dcntel$/i | hit := "task";
    ImageFileName=/\\(Temp\\winhost|Users\\Public\\backgroundTask(Host)?)\.exe$/i | hit := "native-process";
    TargetFileName=/\\(Temp\\winhost|Users\\Public\\backgroundTask(Host)?)\.exe$/i | hit := "native-file";
    *;
  }
| hit=*
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, ImageFileName, TargetFileName, CommandLine, RegObjectName, RegValueName, RegStringValue, TaskName, TaskExecCommand, hit], limit=1000)
```

## Tuning / false positives

Task names and path representations vary; names alone can collide with benign files.

## Validation

Check event availability and parser mappings with `fieldset()`; remove the most restrictive predicate to confirm baseline telemetry.

## Triage / next pivots

Review matching raw events, actor or process lineage, and related authentication, file and network activity around the hit.

## Notes / limitations

A matching event is a lead, not proof of exploitation; collection, retention, process attribution and parser coverage vary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
