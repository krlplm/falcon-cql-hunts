# Find hosts resolving both service domains

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261203-neural-override-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-03 |
| Report / topic | Unit 42 — Neural Override: The Evolution of a Python RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems |
| Source | [Neural Override: The Evolution of a Python RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) (Unit 42, published 2 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1102.002, T1071.001 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: DnsRequest |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

Neural Override’s Telegram C2 and OpenRouter calls may produce DNS requests for both reported domains on the same host.

## Query

```cql
// HUNT-ID: CTI-20261203-neural-override-03
// TITLE: Find hosts resolving both service domains
// HYPOTHESIS: Neural Override’s Telegram C2 and OpenRouter calls may produce DNS requests for both reported domains on the same host.
// ATT&CK: T1102.002, T1071.001 (analyst-mapped)
// SOURCE: https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
// AUTHOR    : krlplm
// Scope DNS events; the report’s defanged domains are re-fanged here.
#event_simpleName=DnsRequest event_platform=Win
// Restrict to the two exact domains, case-insensitively.
| in(field=DomainName, values=["api.telegram.org","openrouter.ai"], ignoreCase=true)
// Normalize case and group by sensor over the selected search window.
| domain := lower(DomainName)
| groupBy(aid, function=[count(domain, distinct=true, as=domains), collect([domain, ContextProcessId, ComputerName], limit=20, separator=" | "), min(@timestamp, as=firstSeen), max(@timestamp, as=lastSeen)], limit=max)
// Require both domains on the same sensor; they need not be the same process.
| domains=2
| table([aid, ComputerName, domain, ContextProcessId, domains, firstSeen, lastSeen], limit=1000)
```

## Tuning / false positives

Both services can be legitimate; correlate DNS process IDs to Python or a packaged executable.

## Validation

Confirm both domain events individually and compare aid and selected window.

## Triage / next pivots

Inspect the process tree on aid and TargetProcessId; pivot to DNS, network and file events by ContextProcessId, and review host logons ±1h.

## Notes / limitations

This is host-level co-occurrence, not proof of a single process or malicious traffic; cached DNS may hide requests.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
