# Find PowerShell changes to Chrome extension policy

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261211-chrome-ext-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-11 |
| Report / topic | WalletLink Chrome extension |
| Source | [Malwarebytes WalletLink](https://www.malwarebytes.com/blog/threat-intel/2026/12/malicious-chrome-extension-secretly-redirects-your-bank-transfer-to-attackers) (2026-12) |
| MITRE ATT&CK | T1176, T1112 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `AsepValueUpdate, RegGenericValueUpdate` · **Recommended window:** 7d · **Cost:** medium · **Hit confidence:** medium |
| Recommended window | 7d |
| Query cost | medium · **Hit confidence:** medium |

## Description

If the fake invoice installer changes Chrome extension policy, a registry update may contain the Chrome extension policy path.

## Query

```cql
// HUNT-ID: CTI-20261211-chrome-ext-02
// TITLE: Find PowerShell changes to Chrome extension policy
// HYPOTHESIS: If the fake invoice installer changes Chrome extension policy, a registry update may contain the Chrome extension policy path.
// ATT&CK: T1176, T1112 (analyst-mapped)
// SOURCE: https://www.malwarebytes.com/blog/threat-intel/2026/12/malicious-chrome-extension-secretly-redirects-your-bank-transfer-to-attackers
// AUTHOR    : krlplm
// Scope to relevant Falcon event types and platform.
in(field=#event_simpleName, values=["AsepValueUpdate", "RegGenericValueUpdate"])
| event_platform=Win
// Behavior associated with policy installation; legitimate enterprise administration also changes these keys.
| regex(regex="Policies[^A-Za-z0-9]Google[^A-Za-z0-9]Chrome[^A-Za-z0-9]Extension", field=RegObjectName, flags="i")
// Retain the newest matching events for analyst review.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, RegObjectName, RegValueName, RegStringValue, ContextProcessId], limit=10000)
```

## Tuning / false positives

Registry telemetry is policy-dependent; pivot to the writer to establish whether PowerShell made the change.

## Validation

In Falcon, test a short window, remove the indicator filters as a telemetry control, and use `fieldset()` to verify fields; validate with a known safe test event when available.

## Triage / next pivots

Review the process tree by `aid` and process IDs, related DNS, network and file events, and host logons around the hit.

## Notes / limitations

Registry telemetry is policy-dependent; pivot to the writer to establish whether PowerShell made the change.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
