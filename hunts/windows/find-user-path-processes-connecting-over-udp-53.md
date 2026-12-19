# Find user-path processes connecting over UDP 53

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261203-hts-backdoors-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-03 |
| Report / topic | ASEC — What Are the Two Backdoors Hidden in the Stock Trading Program? |
| Source | [What Are the Two Backdoors Hidden in the Stock Trading Program?](https://asec.ahnlab.com/en/96898/) (ASEC, date not specified in source text) · **CVE:** n/a |
| MITRE ATT&CK | T1095, T1571 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: NetworkConnectIP4, ProcessRollup2 |
| Recommended window | 7d |
| Query cost | high |
| Hit confidence | medium |

## Description

Quicdoor’s QUIC transport may generate UDP port 53 connections attributed to a process running from AppData or Temp.

## Query

```cql
// HUNT-ID: CTI-20261203-hts-backdoors-04
// TITLE: Find user-path processes connecting over UDP 53
// HYPOTHESIS: Quicdoor’s QUIC transport may generate UDP port 53 connections attributed to a process running from AppData or Temp.
// ATT&CK: T1095, T1571 (analyst-mapped)
// SOURCE: https://asec.ahnlab.com/en/96898/
// AUTHOR    : krlplm
// Scope outbound UDP DNS-port telemetry; protocol 17 is UDP.
#event_simpleName=NetworkConnectIP4 event_platform=Win RemotePort="53" Protocol="17"
// Preserve network context before joining its originating process.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win ImageFileName=/\\(AppData|Temp)\\/i}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[ImageFileName, FileName, CommandLine, ComputerName, UserName], mode=inner)
// Generic DNS clients are behavioral exclusions; adjust after baseline review.
| !in(field=FileName, values=["nslookup.exe"], ignoreCase=true)
// Preserve network and process context; allowlist sensors by aid.
| table([@timestamp, aid, ComputerName, UserName, ContextProcessId, ImageFileName, FileName, CommandLine, RemoteAddressIP4, RemotePort, Protocol], limit=1000)
```

## Tuning / false positives

Allowlist legitimate DNS-capable applications by aid and executable after reviewing them.

## Validation

Compare an authorized UDP/53 connection with process attribution on the same aid.

## Triage / next pivots

Inspect the process tree on aid and TargetProcessId; pivot to DNS, network and file events by ContextProcessId, and review host logons ±1h.

## Notes / limitations

UDP/53 alone does not prove QUIC; join subquery caps can truncate results and multi-cluster joins are unsupported.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
