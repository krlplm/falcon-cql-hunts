# Detect the reported sample hash

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261215-netresec-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-15 |
| Report / topic | NETRESEC — Detecting SilabRAT / SnappyClient C2 Traffic |
| Source | [Detecting SilabRAT / SnappyClient C2 Traffic](https://www.netresec.com/?page=Blog&month=2026-12&post=Detecting-SilabRAT-SnappyClient-C2-Traffic) (NETRESEC, 2026-12-14) · **CVE:** n/a |
| MITRE ATT&CK | T1105 Ingress Tool Transfer (analyst-mapped) |
| CVE | — |
| Type | IOC |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=ProcessRollup2` |
| Recommended window | 30d in chunks |
| Query cost | low |
| Hit confidence | high |

## Description

If the sample described as updater.exe or setup_version_12.9.02.exe executed, its reported MD5 may appear in process telemetry.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261215-netresec-03
// TITLE     : Detect the reported sample hash
// HYPOTHESIS: Execution of the reported sample yields its MD5 in process telemetry.
// ATT&CK    : T1105 (analyst-mapped)
// SOURCE    : https://www.netresec.com/?page=Blog&month=2026-12&post=Detecting-SilabRAT-SnappyClient-C2-Traffic
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope to Windows process execution and the report's sample hash.
#event_simpleName=ProcessRollup2 event_platform=Win MD5HashData=34147fb5b5fcd4b8e12a8b137afad6ab
// [2] Retain recent matches and enrich the tenant label for investigation.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, FileName, ImageFileName, CommandLine, ParentBaseFileName, TargetProcessId, ParentProcessId, MD5HashData, SHA256HashData], limit=10000)
```

## Tuning / false positives

- Authorized malware analysis or testing may execute the sample; validate the host and context before attribution.

## Validation

- Check syntax and a Windows process-only control in Falcon; use `fieldset()` to verify hash availability. Check against an authorized known sample event if available.

## Triage / next pivots

- Trace the process tree using `aid`, `TargetProcessId`, and `ParentProcessId`; pivot to DNS, network and file writes using `ContextProcessId`, and review nearby logons.

## Notes / limitations

- Hash matching misses repacked or modified samples and processes lacking the hash field. The article says this sample was signed; signature status is not used as a filter.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
