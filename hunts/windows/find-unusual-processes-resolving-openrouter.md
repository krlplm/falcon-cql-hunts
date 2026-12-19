# Find unusual processes resolving OpenRouter

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261101-talos-volta-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-01 |
| Report / topic | Cisco Talos — Appraisal by AI: Model-driven victim prioritization in the VOLTA infostealer |
| Source | [Appraisal by AI: Model-driven victim prioritization in the VOLTA infostealer](https://blog.talosintelligence.com/appraisal-by-ai-model-driven-victim-prioritization-in-the-volta-infostealer/) (Cisco Talos, 2026-10-31) · **CVE:** n/a |
| MITRE ATT&CK | T1071.001 (analyst-mapped; technique names in notes) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `DnsRequest + ProcessRollup2` |
| Recommended window | 24h; include process start in the window |
| Query cost | high |
| Hit confidence | low without collection evidence |

## Description

If VOLTA requests LLM-assisted victim appraisal, we expect OpenRouter DNS lookups from processes outside a browser/developer/AI-tool baseline.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261101-talos-volta-04
// TITLE     : Find unusual processes resolving OpenRouter
// HYPOTHESIS: If VOLTA requests LLM-assisted victim appraisal, we expect OpenRouter DNS lookups from processes outside a browser/developer/AI-tool baseline.
// ATT&CK    : T1071.001 (analyst-mapped)
// SOURCE    : https://blog.talosintelligence.com/appraisal-by-ai-model-driven-victim-prioritization-in-the-volta-infostealer/
// AUTHOR    : krlplm
// =====================================================================

// [1] Scope Windows DNS; do not require ComputerName on DNS events.
#event_simpleName=DnsRequest event_platform=Win
// [2] Legitimate third-party service: behavioral context, not a malicious IOC.
| DomainName=/(^|\.)openrouter\.ai\.?$/i  // Match subdomains per guide §4 domain rule
// [3] Attribute DNS using aid and Falcon process IDs; keep the join outside case branches.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[ComputerName, UserName, FileName, ImageFileName, CommandLine, ParentBaseFileName], mode=inner)
// [4] Require a resolved basename before exclusions.
| FileName=*
// EXCLUSIONS (2026-11-01 UTC): starter behavioral tool names, not report IOCs.
// [5] Reduce common legitimate clients; tune by approved image path and aid.
| !in(field=FileName, values=["chrome.exe","msedge.exe","firefox.exe","brave.exe","opera.exe","node.exe","python.exe","pythonw.exe","Code.exe","Cursor.exe","ollama.exe"], ignoreCase=true)
// [6] ComputerName and UserName are enriched from process execution, not required on DNS.
| table([@timestamp, aid, ComputerName, UserName, DomainName, ContextProcessId, FileName, ImageFileName, CommandLine, ParentBaseFileName], limit=1000)
```

## Tuning / false positives

- Custom integrations and command-line clients can legitimately call OpenRouter. Name-based exclusions can hide renamed malware; verify owner, signer, image path, and approved host aid.

## Validation

- Remove stages [2]–[5] for the DNS control; check PR2 coverage separately. Confirm attribution of an authorized benign lookup and inspect join runtime/truncation over 1h.
- Check all referenced fields with `fieldset()` and validate syntax in Falcon over 1h; review volume/runtime and peer-review the mapping. Tenant execution and positive tests remain pending: no Falcon access was used.

## Triage / next pivots

- Pivot DnsRequest by the same aid + ContextProcessId for rolimons.com (case-insensitive, optional trailing dot). Correlate file staging and headless children, then connections by the same process.

## Notes / limitations

- DNS cannot prove an HTTP POST or model invocation. Rolimons is optional enrichment context, not a malicious IOC. No other LLM API hosts are given in the article. The inner join misses absent PR2 and processes starting before the window; widen process coverage when needed. Joins have caps and do not support multi-cluster views; use defineTable/match for larger scopes. T1071.001 (Web Protocols) maps the reported HTTPS workflow, not DNS itself.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
