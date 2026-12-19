# Find campaign payload hashes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261104-inno-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-04 |
| Report / topic | Microsoft — Fake downloads and monetization |
| Source | [Microsoft — Fake-download campaign uses trojanized installers to deliver monetization payloads](https://www.microsoft.com/en-us/security/blog/2026/11/03/fake-download-campaign-uses-trojanized-installers-deliver-monetization-payloads/) · **CVE:** n/a |
| MITRE ATT&CK | T1204.002 User Execution: Malicious File; T1105 Ingress Tool Transfer |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: Falcon event types shown in the first query filter; file telemetry depends on sensor/policy. |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium; validate with correlated evidence. |

## Description

If campaign payloads executed or were written, their reported hashes should appear in process or file events.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261104-inno-01
// TITLE     : Find campaign payload hashes
// HYPOTHESIS: campaign payloads executed or were written, their reported hashes should appear in process or file events.
// ATT&CK    : T1204.002 User Execution: Malicious File; T1105 Ingress Tool Transfer
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/11/03/fake-download-campaign-uses-trojanized-installers-deliver-monetization-payloads/
// AUTHOR    : krlplm
// =====================================================================
// Scope execution and executable writes; keep IOC matching separate from behavior.
#event_simpleName=/^(ProcessRollup2|NewExecutableWritten|PeFileWritten)$/ event_platform=Win
// Match all seven source hashes exactly, ignoring hex case.
| in(field=SHA256HashData, values=["006510ce1da2b7410376f0788c19e55616eb4bcc30072d25b7d0871dc32aa11c","21306fc5716f95e252388f920314b42f1c8bcc7df67cb4d39da30217b96f4044","72750d32b440e9f2b6d05ff3d218a561a75d3d75fb976b461fa59897674a7f70","ab2c2dd37fdcfe1e7620a57f98c80bd063258bea145adc0cc6a0f8b1e24c6a8f","452a210bba4c8d08f7cb7733a816d7220a7fa570a469aea0a997cfc8b594b6a0","523fb81fae0c7beba7b5171243cc0dee7a4d04ae0483be9172eef2394a5a2152","55cd3d36fdcc58016a64398357b2c9724a060da9f0d09266e537a61ec9552e4f"], ignoreCase=true)
// Preserve host identity and pivot fields; missing display fields do not filter rows.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, ImageFileName, TargetFileName, SHA256HashData, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Research samples and approved packaging can match.

## Validation

- Not run in Falcon. Retain only event/platform filters as a 1h telemetry control; use `fieldset()` to confirm fields. Restore filters, check editor syntax and known positive examples, then review volume and truncation warnings.

## Triage / next pivots

- Resolve process ancestry on `aid` + `TargetProcessId`/`ParentProcessId`; attribute DNS, network and writes on `aid` + `ContextProcessId`. Review logons ±1h and correlate source-specific web or installation evidence.

## Notes / limitations

- // TELEMETRY: file-write SHA256HashData is not populated on every sensor/policy; hashes miss repacked samples.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
