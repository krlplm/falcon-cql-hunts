# Review file-sharing and Discord DNS from processes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261119-uat12643-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-19 |
| Report / topic | Cisco Talos — UAT-12643 |
| Source | [Cisco Talos UAT-12643](https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/) · **CVE:** n/a |
| MITRE ATT&CK | T1567.002, T1102 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: DnsRequest and ProcessRollup2 |
| Recommended window | 7d |
| Query cost | high |
| Hit confidence | low |

## Description

If an unusual process resolves services used for exfiltration, this telemetry may reveal it.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261119-uat12643-03
// TITLE     : Review file-sharing and Discord DNS from processes
// HYPOTHESIS: an unusual process resolves services used for exfiltration
// ATT&CK    : T1567.002, T1102
// SOURCE    : https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/
// AUTHOR    : krlplm
// =====================================================================
// Match the named upload host and Discord; both are legitimate services.
#event_simpleName=DnsRequest event_platform=Win
| DomainName=/^(upload\.gofile\.io|discord\.com)$/i
// Resolve the initiating process using Falcon IDs.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[ComputerName, UserName, FileName, CommandLine], mode=inner)
// Exclude common browsers and the Discord client for the Discord branch only.
| case { DomainName=/^discord\.com$/i FileName=/^(discord|chrome|msedge|firefox|brave|opera)\.exe$/i | keep := "no"; * | keep := "yes"; }
| keep="yes"
// Present process context for review.
| table([@timestamp, aid, ComputerName, UserName, DomainName, FileName, CommandLine, ContextProcessId], limit=1000)
```

## Tuning / false positives

- GoFile and Discord are legitimate; DNS alone neither shows uploads nor proves webhook use.

## Validation

- Validate DNS-to-process joining and baseline known clients.

## Triage / next pivots

- Review the event and host context; pivot on `aid` and Falcon process IDs to process tree, DNS, network and file activity, and logons ±1h when available.

## Notes / limitations

- Inspect discord.com/api/webhooks and upload.gofile.io/uploadFile in proxy/WAF logs only; DNS cannot show URL paths. Join truncation and cached DNS limit coverage.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
