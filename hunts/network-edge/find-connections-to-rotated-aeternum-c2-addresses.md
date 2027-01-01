# Find connections to rotated Aeternum C2 addresses

| Field | Value |
|---|---|
| Hunt ID | `CTI-20270101-etherhiding-03` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2027-01-01 |
| Source | [Smart Contracts, Smarter Malware: Unmasking On-Chain Command-and-Control Campaigns](https://unit42.paloaltonetworks.com/etherhiding-blockchain-c2-threat-hunting/) (Unit 42) · **CVE:** n/a |
| MITRE ATT&CK | T1071.001 Web Protocols (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win, Mac, Lin · Data sources: `NetworkConnectIP4` |
| Recommended window | 7d |
| Query cost | low · **Hit confidence:** medium |

## Description

A process using a numeric destination from Aeternum’s rotation history may connect directly to one of the two reported IPv4 addresses.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20270101-etherhiding-03
// TITLE     : Find connections to rotated Aeternum C2 addresses
// HYPOTHESIS: A process using a numeric destination from Aeternum’s rotation history may connect directly to one of the two reported IPv4 addresses.
// ATT&CK    : T1071.001
// SOURCE    : https://unit42.paloaltonetworks.com/etherhiding-blockchain-c2-threat-hunting/
// AUTHOR : krlplm
// =====================================================================
// [1] Include direct connections even without a preceding DNS request.
#event_simpleName=NetworkConnectIP4 (event_platform=Win OR event_platform=Mac OR event_platform=Lin)
// [2] Tables 5 and 12 give historical destinations. Leave ports open across rotations.
| in(field=RemoteAddressIP4, values=["31.172.80.212","176.46.158.52"])
// Keep the latest 10,000 hits and render UTC time for cross-log review.
// Preserve events without a tenant name and display the evidence and process identifiers.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, RemoteAddressIP4, RemotePort, LocalAddressIP4, LocalPort, Protocol, ContextProcessId], limit=10000)
```

## Tuning / false positives

- Address reassignment can produce unrelated hits. Compare ownership at event time and narrow reviewed exceptions by aid and process.

## Validation

- Remove [2] and confirm known outbound events have remote addresses and process IDs.

## Triage / next pivots

- Resolve ContextProcessId and compare the image hash with `CTI-20270101-etherhiding-01`. Check contemporaneous proxy and DNS history for the destination.

## Notes / limitations

- The mapping reflects reported web C2. Socket events alone cannot identify the application protocol or confirm a contract read.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
