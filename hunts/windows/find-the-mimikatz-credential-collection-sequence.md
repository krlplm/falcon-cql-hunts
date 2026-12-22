# Find the Mimikatz credential collection sequence

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261222-crushftp-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-22 |
| Source | [CrushFTP Exploit Leads to Data Exfiltration and INC Ransomware](https://thedfirreport.com/2026/12/14/crushftp-exploit-leads-to-data-exfiltration-and-inc-ransomware/) (The DFIR Report, 14 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1003.001 LSASS Memory, T1003.002 Security Account Manager |
| CVE | — |
| Type | behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium · **Hit confidence:** high |

## Description

The credential batch may expose both the logon password and SAM dump modules on one command line.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261222-crushftp-03
// TITLE     : Find the Mimikatz credential collection sequence
// HYPOTHESIS: The credential batch may expose both the logon password and SAM dump modules on one command line.
// ATT&CK    : T1003.001, T1003.002
// SOURCE    : https://thedfirreport.com/2026/12/14/crushftp-exploit-leads-to-data-exfiltration-and-inc-ransomware/
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope to Windows ProcessRollup2 events for crushftp.
#event_simpleName=ProcessRollup2 event_platform=Win
// [2] Require the first collection module even if the tool was renamed.
| CommandLine=/sekurlsa::logonPasswords/i
// Pair with the SAM module used by the same batch to reduce single-string noise.
| CommandLine=/lsadump::sam/i
// [3] Keep the newest 10,000 hits before formatting UTC time.
// [4] Attach the latest tenant name without dropping unmatched sensors, then project evidence.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, CommandLine, FileName, ImageFileName, ParentBaseFileName, SHA256HashData, MD5HashData, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

- Check authorized assessment activity and commands quoting detection rules.

## Validation

- Run [1] alone over 1h and inspect `fieldset()` for FileName and CommandLine before restoring [2]. Missing telemetry can hide hits.

## Triage / next pivots

- Check for token::elevate, !start.cmd and Result.txt. Follow up on DonPAPI collection, PsExec changes to DisableRestrictedAdmin and restricted-admin RDP.

## Notes / limitations

- Interactive input and separate invocations escape this paired filter.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
