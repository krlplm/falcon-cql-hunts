# Explorer-launched executable in a user staging directory

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261214-stormbamboo-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-14 |
| Report / topic | Medium and Volexity – StormBamboo phishing |
| Source | [StormBamboo Phishing Campaign](https://ismailtasdelen.medium.com/stormbamboo-phishing-campaign-how-nepal-tibet-flood-lures-delivered-sliver-malware-481147cce809) (Medium); [StormBamboo Exploits a Disaster in Nepal](https://www.volexity.com/blog/2026/12/10/stormbamboo-exploits-a-disaster-in-nepal-for-targeted-spear-phishing/) (Volexity, primary, 2026-12-10) |
| MITRE ATT&CK | T1204.002 Malicious File, T1553.005 Mark-of-the-Web Bypass (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d; 30d for IOC sweeps |
| Query cost | medium |
| Hit confidence | low |

## Description

If a user extracts the nested flood-lure archive and launches HEADACHE, Explorer may start an executable with a space in its name from Downloads, Temp or AppData.

## Query

```cql
// CTI-20261214-stormbamboo-04 — Explorer-launched executable in a user staging directory
// AUTHOR    : krlplm
// Behavioral lead only: neither archive name matching nor Mark-of-the-Web removal is established here.
#event_simpleName=ProcessRollup2 event_platform=Win ParentBaseFileName=/^explorer[.]exe$/i
| FileName=/^[^ ]{1,100} .{1,150}[.]exe$/i
| regex(regex="[^A-Za-z0-9](Downloads|Temp|AppData)[^A-Za-z0-9]", field=ImageFileName, flags="i")
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, FileName, ImageFileName, CommandLine, ParentBaseFileName, SHA256HashData, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

Many legitimate installers match; prioritize unusual files and correlate with recent archive downloads.

## Validation

Run on a test host launching a spaced-name executable from Downloads.

## Triage / next pivots

Inspect archive and Zone.Identifier evidence, signatures and outbound HTTPS on aid plus TargetProcessId; examine intervals for the reported 60-second beacon with 30-second jitter.

## Notes / limitations

Event and field availability depends on sensor version and policy; validate in the Event Data Dictionary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
