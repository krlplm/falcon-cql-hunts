# Find browser launches with debugging and profile options

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261211-mac-browser-02` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-12-11 |
| Report / topic | LawfulRAT on macOS |
| Source | [Malwarebytes LawfulRAT](https://www.malwarebytes.com/blog/threat-intel/2026/12/new-mac-malware-hides-your-browser-from-you-while-hackers-use-it) (2026-12) |
| MITRE ATT&CK | T1185, T1059 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Mac · Data sources: `ProcessRollup2` · **Recommended window:** 7d · **Cost:** medium · **Hit confidence:** medium |
| Recommended window | 7d |
| Query cost | medium · **Hit confidence:** medium |

## Description

If a remote operator launches a Chromium browser using a copied profile and debugging interface, its process command line may expose both options.

## Query

```cql
// HUNT-ID: CTI-20261211-mac-browser-02
// TITLE: Find browser launches with debugging and profile options
// HYPOTHESIS: If a remote operator launches a Chromium browser using a copied profile and debugging interface, its process command line may expose both options.
// ATT&CK: T1185, T1059 (analyst-mapped)
// SOURCE: https://www.malwarebytes.com/blog/threat-intel/2026/12/new-mac-malware-hides-your-browser-from-you-while-hackers-use-it
// AUTHOR    : krlplm
// Scope to relevant Falcon event types and platform.
#event_simpleName=ProcessRollup2 event_platform=Mac
// Behavioral approximation: the article describes CDP and a copied profile, not these exact switches.
| in(field=FileName, values=["Google Chrome","Brave Browser","Microsoft Edge","Opera"], ignoreCase=true)
// Unix switches are case-sensitive.
| CommandLine=/--remote-debugging-(port|pipe)(=|[ ]|$)/
| CommandLine=/--user-data-dir(=|[ ]|$)/
// Retain the newest matching events for analyst review.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, CommandLine, FileName, ImageFileName, ParentBaseFileName, SHA256HashData, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

Legitimate browser automation uses these flags; malware can use other CDP launch methods or executable names.

## Validation

In Falcon, test a short window, remove the indicator filters as a telemetry control, and use `fieldset()` to verify fields; validate with a known safe test event when available.

## Triage / next pivots

Review the process tree by `aid` and process IDs, related DNS, network and file events, and host logons around the hit.

## Notes / limitations

Legitimate browser automation uses these flags; malware can use other CDP launch methods or executable names.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
