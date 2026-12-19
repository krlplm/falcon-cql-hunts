# Review non-browser UDP 443 connections

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261118-unit42-07` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-18 |
| Report / topic | Unit 42 — KUKURAT and PerfectPioneer |
| Source | [QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/) (Unit42, 2026-11) · **CVE:** n/a |
| MITRE ATT&CK | T1071.001 Web Protocols, T1573 Encrypted Channel (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `NetworkConnectIP4`, `ProcessRollup2` |
| Recommended window | 1d initially |
| Query cost | high |
| Hit confidence | low |

## Description

If a RAT uses HTTP/3 over QUIC, a non-browser process may initiate unusual UDP 443 connections.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261118-unit42-07
// TITLE     : Review non-browser UDP 443 connections
// HYPOTHESIS: If a RAT uses HTTP/3 over QUIC, a non-browser process may initiate unusual UDP 443 connections.
// ATT&CK    : T1071.001 Web Protocols, T1573 Encrypted Channel
// SOURCE    : https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/
// AUTHOR    : krlplm
// =====================================================================
// Scope outbound IPv4 UDP/443; raw numeric codes are matched as strings.
#event_simpleName=NetworkConnectIP4 Protocol="17" RemotePort="443"
// Attribute to the originating executable.
| join(query={#event_simpleName=ProcessRollup2}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[FileName, ImageFileName, CommandLine, ComputerName], mode=inner)
// Remove common browsers and collaboration clients; behavioral allowlist, not IOCs.
| !in(field="FileName", values=["chrome.exe","msedge.exe","firefox.exe","brave.exe","opera.exe","teams.exe","ms-teams.exe","zoom.exe"], ignoreCase=true)
// Tag user-writable locations for prioritization.
| case { ImageFileName=/\\(Users\\[^\\]+\\(AppData|Downloads|Desktop)|Users\\Public|Windows\\Temp)\\/i | pathRisk := "user-writable"; * | pathRisk := "other or unknown"; }
// Stack process images by host prevalence for rarity review.
| groupBy([ImageFileName, FileName, pathRisk], function=[count(aid, distinct=true, as=hosts), count(as=connections), collect([aid, ComputerName, RemoteAddressIP4, CommandLine], limit=30, separator=" | ")], limit=max)
// Show rare process images first.
| sort(hosts, order=asc, limit=1000)
```

## Tuning / false positives

- Other legitimate applications use QUIC; review destinations and executable provenance before adding scoped exclusions.

## Validation

- Check syntax in the tenant over a short window; remove the behavior or IOC filter and use `fieldset()` to verify source events and fields. Test representative positive events where authorized.

## Triage / next pivots

- Pivot on `aid` and the process IDs to the parent/child tree, DNS, network, file writes and host logons ±1 hour where applicable; investigate identity or message context for third-party logs.

## Notes / limitations

- UDP/443 is not proof of QUIC or encryption. IPv6, missing process starts, join truncation and excluded process names create blind spots.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
