# Reported phishing archive and executable names

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261214-stormbamboo-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-14 |
| Report / topic | Medium and Volexity – StormBamboo phishing |
| Source | [StormBamboo Phishing Campaign](https://ismailtasdelen.medium.com/stormbamboo-phishing-campaign-how-nepal-tibet-flood-lures-delivered-sliver-malware-481147cce809) (Medium); [StormBamboo Exploits a Disaster in Nepal](https://www.volexity.com/blog/2026/12/10/stormbamboo-exploits-a-disaster-in-nepal-for-targeted-spear-phishing/) (Volexity, primary, 2026-12-10) |
| MITRE ATT&CK | T1566.002 Spearphishing Link, T1204.002 Malicious File (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2, FileCreateInfo† and other file-write events† |
| Recommended window | 7d; 30d for IOC sweeps |
| Query cost | medium |
| Hit confidence | medium |

## Description

If a reported StormBamboo lure or loader is written or launched, its source-reported archive or executable basename may appear in file or process telemetry.

## Query

```cql
// CTI-20261214-stormbamboo-03 — Reported phishing archive and executable names
// AUTHOR    : krlplm
// VERIFY FIELD: FileCreateInfo† and other *FileWritten events† in Event Data Dictionary.
#event_simpleName=/^(ProcessRollup2|[A-Za-z]{1,40}FileWritten|FileCreateInfo)$/ event_platform=Win
| case {
    #event_simpleName=ProcessRollup2 FileName=/^(Information on the deceased[.]exe|Application Form[.]exe|Itinerary[.]exe|Reimbursement Plan[.]exe|AIIMS_Raipur[.]exe)$/i | hit := "process";
    #event_simpleName!=ProcessRollup2 | regex(regex="(^|[^A-Za-z0-9])(Information on the deceased[.](tar[.]gz|exe)|Application Form[.](zip|exe)|Itinerary[.]exe|Reimbursement Plan[.](zip|exe)|Billing Information[.]zip|Case Details[.]zip|AIIMS_Raipur[.](zip|exe))$", field=TargetFileName, flags="i") | hit := "write";
    *;
  }
| hit=*
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, TargetFileName, FileName, ImageFileName, CommandLine, SHA256HashData, ContextProcessId, TargetProcessId], limit=10000)
```

## Tuning / false positives

Names are generic and can be reused legitimately; use hashes and provenance to raise confidence.

## Validation

Check file-write event availability with a controlled file and test the reported basename patterns.

## Triage / next pivots

Pivot to download source, email, writer and process tree; compare reported hashes.

## Notes / limitations

Event and field availability depends on sensor version and policy; validate in the Event Data Dictionary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
