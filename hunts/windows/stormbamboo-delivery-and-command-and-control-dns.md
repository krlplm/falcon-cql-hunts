# StormBamboo delivery and command-and-control DNS

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261214-stormbamboo-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-14 |
| Report / topic | Medium and Volexity – StormBamboo phishing |
| Source | [StormBamboo Phishing Campaign](https://ismailtasdelen.medium.com/stormbamboo-phishing-campaign-how-nepal-tibet-flood-lures-delivered-sliver-malware-481147cce809) (Medium); [StormBamboo Exploits a Disaster in Nepal](https://www.volexity.com/blog/2026/12/10/stormbamboo-exploits-a-disaster-in-nepal-for-targeted-spear-phishing/) (Volexity, primary, 2026-12-10) |
| MITRE ATT&CK | T1566.002 Spearphishing Link, T1105 Ingress Tool Transfer, T1071.001 Web Protocols (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: DnsRequest |
| Recommended window | 7d; 30d for IOC sweeps |
| Query cost | medium |
| Hit confidence | medium |

## Description

If StormBamboo delivery or HEADACHE/SLIVER communication occurs, a Windows endpoint may resolve one of the reported delivery or C2 hostnames.

## Query

```cql
// CTI-20261214-stormbamboo-01 — StormBamboo delivery and command-and-control DNS
// AUTHOR    : krlplm
// Source domains are re-fanged from [.] notation; compromised sites may also have legitimate traffic.
// VERIFY FIELD: IP4Records† in Event Data Dictionary.
#event_simpleName=DnsRequest event_platform=Win
| in(field=DomainName, values=["hr.aiimsraipur.edu.in","blog.tibetanmonasteries.com","file.tibetanmonasteries.com","cdn.cloudshare.sbs","oorja.bsnl.in","cdn.jazenetworks.com","aiimsraipur.edu.in","vizagcitypolice.gov.in","doca.gov.in"], ignoreCase=true)
// DnsRequest DomainName is the queried domain, not the user domain; preserve it explicitly.
| QueriedDomain := DomainName
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, QueriedDomain, IP4Records, RequestType, ContextProcessId], limit=10000)
```

## Tuning / false positives

These include compromised legitimate sites; assess the process, timing and proxy URL before concluding compromise.

## Validation

Confirm DnsRequest and DomainName visibility with a known DNS event.

## Triage / next pivots

Pivot using aid and ContextProcessId to the process and network events; inspect proxy or email logs.

## Notes / limitations

Event and field availability depends on sensor version and policy; validate in the Event Data Dictionary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
