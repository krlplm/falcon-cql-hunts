# Find LawfulRAT core execution

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261211-mac-browser-01` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-12-11 |
| Report / topic | LawfulRAT on macOS |
| Source | [Malwarebytes LawfulRAT](https://www.malwarebytes.com/blog/threat-intel/2026/12/new-mac-malware-hides-your-browser-from-you-while-hackers-use-it) (2026-12) |
| MITRE ATT&CK | T1036.005, T1543.001 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Mac · Data sources: `ProcessRollup2` · **Recommended window:** 30d · **Cost:** medium · **Hit confidence:** high |
| Recommended window | 30d |
| Query cost | medium · **Hit confidence:** high |

## Description

If LawfulRAT runs from its reported persistence location, a Mac process event may show com.apple.updateservice/core.

## Query

```cql
// HUNT-ID: CTI-20261211-mac-browser-01
// TITLE: Find LawfulRAT core execution
// HYPOTHESIS: If LawfulRAT runs from its reported persistence location, a Mac process event may show com.apple.updateservice/core.
// ATT&CK: T1036.005, T1543.001 (analyst-mapped)
// SOURCE: https://www.malwarebytes.com/blog/threat-intel/2026/12/new-mac-malware-hides-your-browser-from-you-while-hackers-use-it
// AUTHOR    : krlplm
// Scope to relevant Falcon event types and platform.
#event_simpleName=ProcessRollup2 event_platform=Mac
// Match the reported path tail without assuming a home directory prefix.
| regex(regex="Library[^A-Za-z0-9]Application Support[^A-Za-z0-9]com[.]apple[.]updateservice[^A-Za-z0-9]core$", field=ImageFileName, flags="i")
// Retain the newest matching events for analyst review.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, CommandLine, FileName, ImageFileName, ParentBaseFileName, SHA256HashData, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

The name imitates Apple; validate the binary and its LaunchAgents.

## Validation

In Falcon, test a short window, remove the indicator filters as a telemetry control, and use `fieldset()` to verify fields; validate with a known safe test event when available.

## Triage / next pivots

Review the process tree by `aid` and process IDs, related DNS, network and file events, and host logons around the hit.

## Notes / limitations

The name imitates Apple; validate the binary and its LaunchAgents.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
