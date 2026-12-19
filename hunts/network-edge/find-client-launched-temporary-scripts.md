# Find client-launched temporary scripts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261205-screenconnect-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-05 |
| Report / topic | Cynox Security — Critical ScreenConnect Vulnerability Allows Hackers to Silently Execute Malware on MSP Technicians’ Computers |
| Source | [Critical ScreenConnect Vulnerability Allows Hackers to Silently Execute Malware on MSP Technicians’ Computers](https://medium.com/@cybersec_cynoxsecurity/critical-screenconnect-vulnerability-allows-hackers-to-silently-execute-malware-on-msp-technicians-d4653a159195) (Cynox Security, December 2026) · **CVE:** CVE-2026-84869 |
| MITRE ATT&CK | T1203 Exploitation for Client Execution, T1059.003 Windows Command Shell, T1059.001 PowerShell, T1564.003 Hidden Window (analyst-mapped) |
| CVE | CVE-2026-84869 |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If the reported guest-file-transfer chain runs on a technician host, a ScreenConnect client may launch a temporary batch script or a hidden PowerShell descendant.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261205-screenconnect-01
// TITLE     : Find client-launched temporary scripts
// HYPOTHESIS: If the reported guest-file-transfer chain runs on a technician host, a ScreenConnect client may launch a temporary batch script or a hidden PowerShell descendant.
// ATT&CK    : T1203 Exploitation for Client Execution, T1059.003 Windows Command Shell, T1059.001 PowerShell, T1564.003 Hidden Window
// SOURCE    : https://medium.com/@cybersec_cynoxsecurity/critical-screenconnect-vulnerability-allows-hackers-to-silently-execute-malware-on-msp-technicians-d4653a159195
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: GrandParentBaseFileName† and ScreenConnect client process names† in the Event Data Dictionary and local deployment.
#event_simpleName=ProcessRollup2 event_platform=Win
| case {
    ParentBaseFileName=/^ScreenConnect\.WindowsClient\.exe$/i FileName=/^cmd\.exe$/i CommandLine=/\\Temp\\[^\r\n]{0,500}\.(bat|cmd)([\s"]|$)/i | chain := "client-temp-batch";
    GrandParentBaseFileName=/^ScreenConnect\.WindowsClient\.exe$/i ParentBaseFileName=/^cmd\.exe$/i FileName=/^(powershell|pwsh)\.exe$/i CommandLine=/-(w|windowstyle)\s+hidden([\s"]|$)/i | chain := "client-hidden-powershell";
    *;
  }
| chain=* // Keep candidate client chains.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, GrandParentBaseFileName, FileName, CommandLine, TargetProcessId, ParentProcessId, chain], limit=1000) // Retain lineage.
```

## Tuning / false positives

- Authorized remote-support scripts can match. T1203 describes exploitation of the technician-side client; the process events alone do not establish exploitation or lack of consent.

## Validation

- In Falcon, check syntax over 1h; remove the matching filters to confirm scoped telemetry and use `fieldset()` to verify fields. Where authorized, validate with representative test activity.

## Triage / next pivots

- Review the process tree using `aid` and process IDs; pivot to DNS, network, file and logon activity around the hit and inspect relevant application logs.

## Notes / limitations

- Telemetry and fields vary by sensor and policy; a zero result does not establish absence. Investigate context before attributing a hit to this report.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
