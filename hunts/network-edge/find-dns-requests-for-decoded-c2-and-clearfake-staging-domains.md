# Find DNS requests for decoded C2 and ClearFake staging domains

| Field | Value |
|---|---|
| Hunt ID | `CTI-20270101-etherhiding-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2027-01-01 |
| Source | [Smart Contracts, Smarter Malware: Unmasking On-Chain Command-and-Control Campaigns](https://unit42.paloaltonetworks.com/etherhiding-blockchain-c2-threat-hunting/) (Unit 42) · **CVE:** n/a |
| MITRE ATT&CK | T1071.001 Web Protocols, T1105 Ingress Tool Transfer (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win, Mac, Lin · Data sources: `DnsRequest` with `IP4Records`† |
| Recommended window | 7d |
| Query cost | low · **Hit confidence:** medium |

## Description

An endpoint following the contract configuration may resolve a rotated C2 domain or either ClearFake payload host.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20270101-etherhiding-02
// TITLE     : Find DNS requests for decoded C2 and ClearFake staging domains
// HYPOTHESIS: An endpoint following the contract configuration may resolve a rotated C2 domain or either ClearFake payload host.
// ATT&CK    : T1071.001, T1105
// SOURCE    : https://unit42.paloaltonetworks.com/etherhiding-blockchain-c2-threat-hunting/
// AUTHOR : krlplm
// =====================================================================
// [1] Cover clients and servers resolving the reported infrastructure.
#event_simpleName=DnsRequest (event_platform=Win OR event_platform=Mac OR event_platform=Lin)
// [2] Tables 10 and 12. Accept subdomains and a trailing root dot while rejecting lookalikes.
| DomainName=/(^|[.])(legsotier[.]us|reservedljsu1[.]my|cdnjsdelivr[.]beer|enter-pverif-code[.]info)[.]?$/i
// [3] DnsRequest uses the mandatory DomainName column for the query, which collides with the user domain.
// VERIFY FIELD: IP4Records† in Event Data Dictionary.
| QueriedDomain := DomainName
// Keep the latest 10,000 hits and render UTC time for cross-log review.
// Preserve events without a tenant name and display the evidence and process identifiers.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, QueriedDomain, IP4Records, RequestType, ContextProcessId], limit=10000)
```

## Tuning / false positives

- Threat intelligence enrichment may resolve each indicator. Identify the requesting process before excluding a scanner.

## Validation

- Drop [2] and compare QueriedDomain with DomainName on routine requests. Check whether answer records are populated.

## Triage / next pivots

- Trace the resolver process and compare subsequent connections with IP4Records. Check proxy logs for /zip.php, /app.exe or /dll.php on the corresponding ClearFake hosts.

## Notes / limitations

- Cached answers and encrypted DNS can bypass this view. Resolution alone cannot establish a transfer.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
