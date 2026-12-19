# Find unusual ScreenConnect service launches

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261205-screenconnect-03` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-05 |
| Report / topic | Cynox Security — Critical ScreenConnect Vulnerability Allows Hackers to Silently Execute Malware on MSP Technicians’ Computers |
| Source | [Critical ScreenConnect Vulnerability Allows Hackers to Silently Execute Malware on MSP Technicians’ Computers](https://medium.com/@cybersec_cynoxsecurity/critical-screenconnect-vulnerability-allows-hackers-to-silently-execute-malware-on-msp-technicians-d4653a159195) (Cynox Security, December 2026) · **CVE:** CVE-2026-84869 |
| MITRE ATT&CK | T1219.002 Remote Access Software, T1036.005 Match Legitimate Name or Location, T1543.003 Windows Service (analyst-mapped) |
| CVE | CVE-2026-84869 |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If a rebranded ScreenConnect client establishes remote access, its binary metadata or service-launched image may reveal an unexpected location or update-themed name.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261205-screenconnect-03
// TITLE     : Find unusual ScreenConnect service launches
// HYPOTHESIS: If a rebranded ScreenConnect client establishes remote access, its binary metadata or service-launched image may reveal an unexpected location or update-themed name.
// ATT&CK    : T1219.002 Remote Access Software, T1036.005 Match Legitimate Name or Location, T1543.003 Windows Service
// SOURCE    : https://medium.com/@cybersec_cynoxsecurity/critical-screenconnect-vulnerability-allows-hackers-to-silently-execute-malware-on-msp-technicians-d4653a159195
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: OriginalFileName†, CompanyName† and ScreenConnect client names†; availability and spelling differ by tenant (PE version metadata may only exist on PeVersionInfo† events, not ProcessRollup2; if empty, the first two branches never fire).
#event_simpleName=ProcessRollup2 event_platform=Win
| case {
    OriginalFileName=/^ScreenConnect\.(WindowsClient|ClientService)\.exe$/i ImageFileName=/\\(Users|ProgramData|Windows\\Temp)\\/i | reason := "unusual-location";
    OriginalFileName=/^ScreenConnect\.(WindowsClient|ClientService)\.exe$/i FileName=/(update|windows)/i | reason := "update-themed-name";
    ParentBaseFileName=/^services\.exe$/i FileName=/^ScreenConnect\.(WindowsClient|ClientService)\.exe$/i | reason := "service-launch";
    *;
  }
| reason=* // Include service launches independently of installation method.
| groupBy([aid, reason, FileName, ImageFileName], function=[min(@timestamp, as=firstSeen), count(as=executions), collect([ComputerName, UserName, CommandLine, OriginalFileName, CompanyName], limit=10, separator=" | ")], limit=max) // First observed within the selected window, not true installation time.
| firstSeen := formatTime("%Y-%m-%d %H:%M:%S", field=firstSeen, timezone="UTC") // Label display time as UTC.
| table([aid, ComputerName, UserName, reason, FileName, ImageFileName, OriginalFileName, CompanyName, CommandLine, firstSeen, executions], limit=1000) // Present service and metadata context.
```

## Tuning / false positives

- Normal ScreenConnect services and approved remote support installations will match; baseline first-seen per aid against an approved inventory. The source gives no rebranded binary name or path; names and metadata† are provisional.

## Validation

- In Falcon, check syntax over 1h; remove the matching filters to confirm scoped telemetry and use `fieldset()` to verify fields. Where authorized, validate with representative test activity.

## Triage / next pivots

- Review the process tree using `aid` and process IDs; pivot to DNS, network, file and logon activity around the hit and inspect relevant application logs.

## Notes / limitations

- Telemetry and fields vary by sensor and policy; a zero result does not establish absence. Investigate context before attributing a hit to this report.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
