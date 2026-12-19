# Find Python connections on observed ports

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261204-softwareok-07` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-04 |
| Report / topic | Microsoft Threat Intelligence — Unpacking the SoftwareOK attack chain |
| Source | [Microsoft Threat Intelligence — Unpacking the SoftwareOK attack chain](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) (Microsoft Threat Intelligence, published 2 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1071.001 Web Protocols (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: NetworkConnectIP4, ProcessRollup2 |
| Recommended window | 7d |
| Query cost | high |
| Hit confidence | low |

## Description

If the Python agent communicates on the observed WebSocket ports, a Python process may connect to an external address on TCP 9876 or 9092.

## Query

```cql
// HUNT-ID: CTI-20261204-softwareok-07
// TITLE: Find Python connections on observed ports
// HYPOTHESIS: If the Python agent communicates on the observed WebSocket ports, a Python process may connect to an external address on TCP 9876 or 9092.
// ATT&CK: T1071.001 Web Protocols (analyst-mapped)
// SOURCE: https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
// AUTHOR    : krlplm
#event_simpleName=NetworkConnectIP4 event_platform=Win
| in(field=RemotePort, values=["9876","9092"])
// Exclude loopback; verify protocol in available telemetry because the port alone does not prove TCP or WebSocket.
| !cidr(RemoteAddressIP4, subnet=["127.0.0.0/8"])
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win FileName=/^pythonw?\.exe$/i}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[FileName, ImageFileName, CommandLine], mode=inner)
| table([@timestamp, aid, ComputerName, RemoteAddressIP4, RemotePort, ContextProcessId, FileName, ImageFileName, CommandLine], limit=1000)
```

## Tuning / false positives

Python services may legitimately use these ports. Process joins can truncate and omit results.

## Validation

Check event availability and parser mappings with `fieldset()`; remove the most restrictive predicate to confirm baseline telemetry.

## Triage / next pivots

Review matching raw events, actor or process lineage, and related authentication, file and network activity around the hit.

## Notes / limitations

A matching event is a lead, not proof of exploitation; collection, retention, process attribution and parser coverage vary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
