# Trace renamed Restic backup commands

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261222-crushftp-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-22 |
| Source | [CrushFTP Exploit Leads to Data Exfiltration and INC Ransomware](https://thedfirreport.com/2026/12/14/crushftp-exploit-leads-to-data-exfiltration-and-inc-ransomware/) (The DFIR Report, 14 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1567.002 Exfiltration to Cloud Storage, T1036.005 Match Legitimate Name or Location |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=ProcessRollup2` |
| Recommended window | 30d |
| Query cost | medium · **Hit confidence:** medium |

## Description

The file server may run winupdate.exe with Restic backup arguments after PowerShell configures the Wasabi repository.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261222-crushftp-02
// TITLE     : Trace renamed Restic backup commands
// HYPOTHESIS: The file server may run winupdate.exe with Restic backup arguments after PowerShell configures the Wasabi repository.
// ATT&CK    : T1567.002, T1036.005
// SOURCE    : https://thedfirreport.com/2026/12/14/crushftp-exploit-leads-to-data-exfiltration-and-inc-ransomware/
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope to Windows ProcessRollup2 events for crushftp.
#event_simpleName=ProcessRollup2 event_platform=Win
// [2] Match the reported rename even for the second scheduled backup.
| FileName=/^winupdate[.]exe$/i
// Require the Restic operation with the list switch or the reported user tree.
| regex(regex="(^|[^A-Za-z])backup +.*(--files-from( |$)|E:[^A-Za-z0-9]Users([^A-Za-z0-9]|$))", field=CommandLine, flags="i")
// [3] Keep the newest 10,000 hits before formatting UTC time.
// [4] Attach the latest tenant name without dropping unmatched sensors, then project evidence.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, CommandLine, FileName, ImageFileName, ParentBaseFileName, SHA256HashData, MD5HashData, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

- Verify approved backup schedules and repositories before escalation.

## Validation

- Run [1] alone over 1h and inspect `fieldset()` for FileName and CommandLine before restoring [2]. Missing telemetry can hide hits.

## Triage / next pivots

- Inspect Recovery Diagnostics, new.ps1 and new.txt. Compare DNS for s3.wasabisys.com and outbound TLS volume with the backup window.

## Notes / limitations

- Endpoint connections lack byte counts. Verify transfers in proxy or flow records.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
