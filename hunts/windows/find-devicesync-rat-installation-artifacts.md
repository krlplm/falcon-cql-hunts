# Find DeviceSync RAT installation artifacts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261127-softwareok-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-27 |
| Report / topic | ASEC — Software Supply Chain Attack via the Official SoftwareOK Website: Tampering with Q-Dir and DesktopOK Installation Files |
| Source | [Software Supply Chain Attack via the Official SoftwareOK Website: Tampering with Q-Dir and DesktopOK Installation Files](https://asec.ahnlab.com/en/96827/) (ASEC, 2026-11-26) · **CVE:** n/a |
| MITRE ATT&CK | T1105 Ingress Tool Transfer, T1059.006 Python (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2, NewExecutableWritten, PeFileWritten, NewScriptWritten, FileCreateInfo† |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If the reported RAT was installed, file writes may show named components under DeviceSync b2, or pythonw.exe may execute the reported agent from its py39 directory.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261127-softwareok-04
// TITLE     : Find DeviceSync RAT installation artifacts
// HYPOTHESIS: If the reported RAT was installed, file writes may show named components under DeviceSync b2, or pythonw.exe may execute the reported agent from its py39 directory.
// ATT&CK    : T1105 Ingress Tool Transfer, T1059.006 Python
// SOURCE    : https://asec.ahnlab.com/en/96827/
// AUTHOR    : krlplm
// =====================================================================
// Scope process starts and file writes, including generic file creation.
in(field=#event_simpleName, values=["ProcessRollup2","NewExecutableWritten","PeFileWritten","NewScriptWritten","FileCreateInfo"])
| event_platform=Win
// VERIFY FIELD: FileCreateInfo† event and TargetFileName in Event Data Dictionary.
// TELEMETRY: generic file writes depend on sensor and policy.
// Match reported installation roots, component names, and agent execution.
| case {
    #event_simpleName=ProcessRollup2 FileName=/^pythonw\.exe$/i ImageFileName=/\\ProgramData\\(Microsoft\\)?DeviceSync\\b2\\py39\\pythonw\.exe$/i CommandLine=/\\DeviceSync\\b2\\py39\\agent\\py_client_dsv2\.py(["\s]|$)/i | activity := "RAT execution";
    TargetFileName=/\\ProgramData\\(Microsoft\\)?DeviceSync\\b2\\([^\\]{1,100}\\){0,5}(7zr\.exe|dsv2_py39_agent\.7z|pythonw\.exe|py_client_dsv2\.py)$/i | activity := "component write";
    *;
  }
// Present matching artifacts and process context.
| activity=*
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, activity, TargetFileName, ImageFileName, CommandLine, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Validate the process tree and file hashes; benign software or tests may use similar paths.

## Validation

- Paste into Falcon over 1h and check syntax; remove the identifying filters to confirm event coverage. Inspect `fieldset()` per event type; safely test file creation and Python execution. These queries were not run against a Falcon tenant.

## Triage / next pivots

- Pivot on `aid` and process IDs to the process tree, DNS, connections and file writes; inspect host logons around the event (±1h).

## Notes / limitations

- The source does not specify the destination of each downloaded tool or archive; this path scope is a hunt assumption. Archive writes may be absent.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
