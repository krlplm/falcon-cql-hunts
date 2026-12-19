# Detect Yoba-style DGA and proxy communication

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261028-yoba-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-28 |
| Report / topic | Check Point — Yoba signed-binary abuse |
| Source | [Tricks from the Past deployed via signed ChatGPT and Claude binaries](https://research.checkpoint.com/2026/tricks-from-the-past-deployed-via-signed-chatgpt-and-claude-binaries/) (Check Point Research, 2026-10-27) · **CVE:** n/a |
| MITRE ATT&CK | T1568.002 Domain Generation Algorithms, T1071.004 DNS, T1090.001 Internal Proxy, T1572 Protocol Tunneling (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `DnsRequest`, `NetworkConnectIP4`, `ProcessRollup2` |
| Recommended window | 7d; start with 24h |
| Query cost | high |
| Hit confidence | low |

## Description

If Yoba uses DNS tasking and Tor, we expect its dictionary DGA pattern, non-browser resolver discovery, or reported SOCKS and bridge connections.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261028-yoba-03
// TITLE     : Detect Yoba-style DGA and proxy communication
// HYPOTHESIS: If Yoba uses DNS tasking and Tor, we expect its dictionary DGA pattern, non-browser resolver discovery, or reported SOCKS and bridge connections.
// ATT&CK    : T1568.002 Domain Generation Algorithms, T1071.004 DNS, T1090.001 Internal Proxy, T1572 Protocol Tunneling
// SOURCE    : https://research.checkpoint.com/2026/tricks-from-the-past-deployed-via-signed-chatgpt-and-claude-binaries/
// AUTHOR    : krlplm
// =====================================================================
// Scope chain communication before process attribution.
#event_simpleName=/^(DnsRequest|NetworkConnectIP4)$/ event_platform=Win
// DGA dictionary comes from the report; this rule is behavioral, not invented IOCs.
| case {
    #event_simpleName=DnsRequest DomainName=/^(silver|amber|wild|tiny|brave|lucky|calm|sharp|swift|bright|quiet|bold|gentle|fierce|royal|mystic|username|degenerate|allblack|kizta|graf)-(tiger|river|stone|cloud|wolf|ocean|forest|mountain|eagle|raven|ember|comet|fox|dragon|piano|viper|yoba|yyoba|static|cpp|example)-(runs|jumps|sings|sleeps|flies|hunts|burns|floats|shines|whispers|roars|dreams|strikes|glides|watches|hides|duty|free)-[0-9]{1,3}\.dedyn\.io\.?$/i | signal := "DGA";
    #event_simpleName=DnsRequest DomainName=/^dns\.google\.?$/i | signal := "resolver candidate";
    #event_simpleName=NetworkConnectIP4 RemoteAddressIP4="127.0.0.1" RemotePort="9550" | signal := "SOCKS candidate";
    #event_simpleName=NetworkConnectIP4 RemoteAddressIP4="51.89.228.250" RemotePort="21668" | signal := "bridge pair";
    #event_simpleName=NetworkConnectIP4 RemoteAddressIP4="51.89.231.85" RemotePort="24526" | signal := "bridge pair";
    *;
  }
// Reduce input before the costly process join.
| signal=*
// Attribute processes; retain unattributed DGA and proxy events.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[ComputerName, UserName, FileName, ImageFileName, CommandLine], mode=left)
// Treat legitimate dns.google as a weak signal only with known non-browser attribution.
| case {
    signal="resolver candidate" FileName=* FileName!=/^(chrome|msedge|firefox|brave|opera|iexplore)\.exe$/i | retain := "yes";
    signal!="resolver candidate" | retain := "yes";
    *;
  }
// Drop ordinary browser discovery and unattributed resolver-only events.
| retain="yes"
// Present process context without requiring network hostname population.
| table([@timestamp, aid, ComputerName, UserName, signal, ContextProcessId, FileName, ImageFileName, CommandLine, DomainName, RemoteAddressIP4, RemotePort], limit=1000)
```

## Tuning / false positives

- Approved Tor, developer proxies and legitimate non-browser DNS clients match. Review exclusions by aid plus validated process path. Resolver-only confidence is low.

## Validation

- Not run in Falcon. Paste into Advanced Event Search over 1h to check syntax. Remove detection filters, retaining event/platform scope, and use `fieldset()` to verify telemetry and fields. For correlations, confirm both process and context event coverage; inspect a known benign pair. Review volume before widening the window.

## Triage / next pivots

- Resolve the host by `aid`. Pivot process trees using `TargetProcessId` / `ParentProcessId`; link `ContextProcessId` to PR2 `TargetProcessId` on the same aid. Inspect DNS/network, file writes, and host logons ±1h. Check the full parent image path before attribution.

## Notes / limitations

- dns.google DNS resolution is only a candidate for subsequent DoH, not evidence of HTTPS/TXT tasking. Confirm /resolve and type=TXT in proxy logs. DoH hides the generated domain from normal DNS telemetry; loopback collection also varies. UA `Mozilla/5.0 (Windows NT 10.0; Win64;)` is a weak proxy-only note. Join results can truncate and join is unsupported in multi-cluster views; use short windows.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
