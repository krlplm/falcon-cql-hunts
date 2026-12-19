# Find fake Anthropic preview phishing DNS

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261030-fake-anthropic-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-30 |
| Report / topic | Cofense — Would Your Employees Join a Fake Anthropic AI Preview? |
| Source | [Would Your Employees Join a Fake Anthropic AI Preview?](https://cofense.com/blog/would-your-employees-join-a-fake-anthropic-ai-preview) (Cofense, date not stated in source text) · **CVE:** n/a |
| MITRE ATT&CK | T1566.002 Spearphishing Link; T1056.003 Web Portal Capture (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `DnsRequest` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If a user reached reported phishing pages, we expect DNS for the literal lookalike hostnames.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261030-fake-anthropic-01
// TITLE     : Find fake Anthropic preview phishing DNS
// HYPOTHESIS: If a user reached reported phishing pages, we expect DNS for the literal lookalike hostnames.
// ATT&CK    : T1566.002 Spearphishing Link; T1056.003 Web Portal Capture (analyst-mapped)
// SOURCE    : https://cofense.com/blog/would-your-employees-join-a-fake-anthropic-ai-preview
// AUTHOR    : krlplm
// =====================================================================
// DNS is endpoint-visible evidence for the phishing hostnames.
#event_simpleName=DnsRequest event_platform=Win
// Refanged literal lookalikes only; exclude legitimate service domains.
| DomainName=/(^|\.)(us968web-zoom\.us|goo\.gle-access-eventregister\.icu|office\.com-access-sharepoint\.com)\.?$/i
// Retain process context without requiring host-name population.
| table([@timestamp, aid, ComputerName, DomainName, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Confirm file provenance, approved deployments and security tests. Names and shared infrastructure can collide with benign activity. Apply exclusions only after validating the process path, signer and parent; narrow the host group and time range before expanding.

## Validation

- Not executed in Falcon. Check syntax over 1h. Remove detection filters/joins, keep each event/platform scope, and run `fieldset()` to verify collection and fields. Confirm a known positive on an authorized lab host; zero rows alone do not establish absence.

## Triage / next pivots

- Build the process tree on aid + TargetProcessId; link ContextProcessId to PR2 TargetProcessId. Inspect parent/children, process DNS/network and file writes, plus host logons ±1h. Preserve raw matching events and inspect the actual artifact.

## Notes / limitations

- zpr.io is an abused legitimate shortener and omitted because DNS cannot distinguish malicious links. gotowebinar.com, office.com, sharepoint.com and cofense.com are excluded. No full malicious URL is supplied. DNS may be prefetch/scanning and cannot establish CAPTCHA completion or credential submission; use email, proxy/WAF and identity logs.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
