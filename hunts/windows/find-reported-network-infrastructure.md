# Find reported network infrastructure

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261204-softwareok-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-04 |
| Report / topic | Microsoft Threat Intelligence — Unpacking the SoftwareOK attack chain |
| Source | [Microsoft Threat Intelligence — Unpacking the SoftwareOK attack chain](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) (Microsoft Threat Intelligence, published 2 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1071.001 Web Protocols; T1105 Ingress Tool Transfer |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: NetworkConnectIP4, DnsRequest |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If the SoftwareOK Python RAT or native backdoor contacts the listed infrastructure, Falcon may record one of the reported IPs or DNS names.

## Query

```cql
// HUNT-ID: CTI-20261204-softwareok-02
// TITLE: Find reported network infrastructure
// HYPOTHESIS: If the SoftwareOK Python RAT or native backdoor contacts the listed infrastructure, Falcon may record one of the reported IPs or DNS names.
// ATT&CK: T1071.001 Web Protocols; T1105 Ingress Tool Transfer
// SOURCE: https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
// AUTHOR    : krlplm
// IPs and domains are refanged from Microsoft’s defanged indicators.
in(field=#event_simpleName, values=["NetworkConnectIP4","DnsRequest"])
| event_platform=Win
| case {
    #event_simpleName=NetworkConnectIP4 | in(field=RemoteAddressIP4, values=["8.210.69.51","47.238.130.37","8.210.203.136","47.239.64.37","8.210.20.147","47.238.75.255","47.238.204.139"]) | hit := "ip";
    #event_simpleName=DnsRequest DomainName=/^([a-z0-9-]{1,63}\.){0,10}(c1a2\.top|cloudfronts\.top)\.?$/i | hit := "dns";
    *;
  }
| hit=*
| table([@timestamp, aid, ComputerName, #event_simpleName, RemoteAddressIP4, RemotePort, DomainName, ContextProcessId, hit], limit=1000)
```

## Tuning / false positives

Infrastructure may be reassigned; DNS may be resolved by a proxy or another process.

## Validation

Check event availability and parser mappings with `fieldset()`; remove the most restrictive predicate to confirm baseline telemetry.

## Triage / next pivots

Review matching raw events, actor or process lineage, and related authentication, file and network activity around the hit.

## Notes / limitations

A matching event is a lead, not proof of exploitation; collection, retention, process attribution and parser coverage vary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
