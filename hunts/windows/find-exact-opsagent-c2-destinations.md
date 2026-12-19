# Find exact OpsAgent C2 destinations

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261119-auditteam-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-19 |
| Report / topic | Securelist — AuditTeam OpsAgent |
| Source | [Securelist AuditTeam](https://securelist.com/auditteam-opsagent-forced-audit/122031/) · **CVE:** n/a |
| MITRE ATT&CK | T1071.001 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: DnsRequest, NetworkConnectIP4 |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If a host queries a reported C2 hostname or connects to the reported IP, this telemetry may reveal it.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261119-auditteam-02
// TITLE     : Find exact OpsAgent C2 destinations
// HYPOTHESIS: a host queries a reported C2 hostname or connects to the reported IP
// ATT&CK    : T1071.001
// SOURCE    : https://securelist.com/auditteam-opsagent-forced-audit/122031/
// AUTHOR    : krlplm
// =====================================================================
// Scope to DNS and outbound IPv4 events.
in(field=#event_simpleName, values=["DnsRequest","NetworkConnectIP4"])
// Exact reported CloudFront hosts only; never match all CloudFront.
| case { #event_simpleName=DnsRequest DomainName=/^(d19v1tntmz2i98\.cloudfront\.net|d35htktbyt7nxc\.cloudfront\.net)$/i | ioc := "domain"; #event_simpleName=NetworkConnectIP4 RemoteAddressIP4="157.20.104.111" | ioc := "ip"; *; }
| ioc=*
// Use aid for network events.
| table([@timestamp, aid, #event_simpleName, ContextProcessId, DomainName, RemoteAddressIP4, RemotePort, ioc], limit=1000)
```

## Tuning / false positives

- Infrastructure may be reassigned; corroborate with process and file evidence.

## Validation

- Verify DNS and network visibility using known benign events.

## Triage / next pivots

- Review the event and host context; pivot on `aid` and Falcon process IDs to process tree, DNS, network and file activity, and logons ±1h when available.

## Notes / limitations

- GitHub dead drop github.com/RonaldCMalcolm1983/staticPage is URL-level: inspect proxy logs. CloudFront infrastructure is shared.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
