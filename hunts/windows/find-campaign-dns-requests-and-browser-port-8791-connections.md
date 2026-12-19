# Find campaign DNS requests and browser port 8791 connections

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261209-clickfix-opencode-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-09 |
| Source | [ClickFix campaign targets crypto users with AI coding agent](https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/) (Microsoft Threat Intelligence, 2026-12-08) |
| MITRE ATT&CK | T1071.001 Web Protocols; T1090 Proxy |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `DnsRequest, NetworkConnectIP4, ProcessRollup2` |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

The extension or runner will resolve a reported campaign domain, or a browser process will connect to the reported WebSocket port 8791.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261209-clickfix-opencode-01
// TITLE     : Find campaign DNS requests and browser port 8791 connections
// HYPOTHESIS: The extension or runner will resolve a reported campaign domain, or a browser process will connect to the reported WebSocket port 8791.
// ATT&CK    : T1071.001 Web Protocols; T1090 Proxy
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/
// AUTHOR    : krlplm
// =====================================================================
// [1] Restrict to DNS IOCs and the separately labelled behavioral port lead.
// Domains in the source were defanged and are refanged here.
#event_simpleName=/^(DnsRequest|NetworkConnectIP4)$/ event_platform=Win
| case {
    #event_simpleName=DnsRequest DomainName=/^(wln\.ink|pt\.macbookboost\.pro|pt\.macosboost\.pro|c\.doghodl\.com)\.?$/i | reason := "reported domain";
    #event_simpleName=NetworkConnectIP4 RemotePort=8791 | reason := "behavioral port 8791";
    *;
  }
// [2] Resolve the originating process using Falcon process IDs; preserve network fields.
| reason=*
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win | processName := FileName | processCommand := CommandLine}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[processName, processCommand], mode=left, start=7d)
// [3] Keep all IOC DNS hits; port-only hits require a browser process.
| case {
    reason="reported domain" | keep := "yes";
    reason="behavioral port 8791" processName=/^(chrome|msedge|brave|opera)\.exe$/i | keep := "yes";
    *;
  }
| keep="yes"
// [4] Show attribution and destination; scope host allowlists by aid.
| table([@timestamp, aid, ComputerName, UserName, reason, DomainName, RemoteAddressIP4, RemotePort, ContextProcessId, processName, processCommand], limit=1000)
```

## Tuning / false positives

- Review approved administration and known software against the user and host baseline.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to verify event fields, then check a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs to the process tree, associated file, DNS and network events, and nearby logons.

## Notes / limitations

- Port 8791 alone is behavioral, not an IOC or proof of WebSocket C2. Process joins can miss older starts or be truncated; DNS may be cached or resolved elsewhere. No Falcon HTTP URL is assumed.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
