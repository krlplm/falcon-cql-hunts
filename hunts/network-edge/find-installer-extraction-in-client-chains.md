# Find installer extraction in client chains

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261205-screenconnect-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-05 |
| Report / topic | Cynox Security — Critical ScreenConnect Vulnerability Allows Hackers to Silently Execute Malware on MSP Technicians’ Computers |
| Source | [Critical ScreenConnect Vulnerability Allows Hackers to Silently Execute Malware on MSP Technicians’ Computers](https://medium.com/@cybersec_cynoxsecurity/critical-screenconnect-vulnerability-allows-hackers-to-silently-execute-malware-on-msp-technicians-d4653a159195) (Cynox Security, December 2026) · **CVE:** CVE-2026-84869 |
| MITRE ATT&CK | T1218.007 Msiexec, T1203 Exploitation for Client Execution (analyst-mapped) |
| CVE | CVE-2026-84869 |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If the reported ScreenConnect script unpacks an installer, msiexec may run an administrative extraction from a command shell descended from the technician client.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261205-screenconnect-02
// TITLE     : Find installer extraction in client chains
// HYPOTHESIS: If the reported ScreenConnect script unpacks an installer, msiexec may run an administrative extraction from a command shell descended from the technician client.
// ATT&CK    : T1218.007 Msiexec, T1203 Exploitation for Client Execution
// SOURCE    : https://medium.com/@cybersec_cynoxsecurity/critical-screenconnect-vulnerability-allows-hackers-to-silently-execute-malware-on-msp-technicians-d4653a159195
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: GrandParentBaseFileName† and ScreenConnect.WindowsClient.exe† in the Event Data Dictionary.
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^msiexec\.exe$/i // Focus on Windows Installer.
| ParentBaseFileName=/^(cmd|powershell|pwsh)\.exe$/i // Script-driven extraction.
| GrandParentBaseFileName=/^ScreenConnect\.WindowsClient\.exe$/i // Direct two-level lineage only.
| CommandLine=/(^|\s)\/a([\s"]|$)|(^|\s)TARGETDIR=/i // Administrative install or explicit extraction target.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, GrandParentBaseFileName, FileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000) // Support tree review.
```

## Tuning / false positives

- Legitimate support and MSI administration can use these options. Longer cmd → PowerShell chains will not have the client as immediate grandparent; pivot from the preceding hunt.

## Validation

- In Falcon, check syntax over 1h; remove the matching filters to confirm scoped telemetry and use `fieldset()` to verify fields. Where authorized, validate with representative test activity.

## Triage / next pivots

- Review the process tree using `aid` and process IDs; pivot to DNS, network, file and logon activity around the hit and inspect relevant application logs.

## Notes / limitations

- Telemetry and fields vary by sensor and policy; a zero result does not establish absence. Investigate context before attributing a hit to this report.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
