# Follow mail-client launches of browsers

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261217-softseal-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-17 |
| Source | [Check Point, December 2026](https://blog.checkpoint.com/email-security/the-phish-that-passed-every-check-what-softseal-means-for-your-security-strategy/) · **CVE:** n/a |
| MITRE ATT&CK | T1566.002 Spearphishing Link, T1204.001 Malicious Link (analyst-mapped) |
| CVE | — |
| Type | behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium · **Hit confidence:** low |

## Description

If a recipient follows a SoftSeal-style forged account notice from a desktop mail client, a browser may start as a child of that client.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261217-softseal-01
// TITLE     : Follow mail-client launches of browsers
// HYPOTHESIS: If a recipient follows a SoftSeal-style forged account notice from a desktop mail client, a browser may start as a child of that client.
// ATT&CK    : T1566.002 Spearphishing Link, T1204.001 Malicious Link (analyst-mapped)
// SOURCE    : https://blog.checkpoint.com/email-security/the-phish-that-passed-every-check-what-softseal-means-for-your-security-strategy/
// AUTHOR    : krlplm
// =====================================================================
// Scope and filters
#event_simpleName=ProcessRollup2 event_platform=Win
// Generic click-through pivot; browser launches are common and do not establish phishing.
| in(field="ParentBaseFileName", values=["outlook.exe","olk.exe","thunderbird.exe"], ignoreCase=true)
| in(field="FileName", values=["chrome.exe","msedge.exe","firefox.exe"], ignoreCase=true)
// Preserve event fields for triage and cap returned rows.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, ParentBaseFileName, FileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

Baseline normal mail-to-browser launches; investigate unexpected suspension notices and correlate with email and browser/proxy records. Existing browser processes, webmail and other clients can evade this pivot.

## Validation

In Falcon, remove the hunt filters while retaining the event and platform scope; confirm telemetry exists and use `fieldset()` to check fields. Test a safe representative event where authorized.

## Triage / next pivots

Pivot on `aid` and the process ID to the process tree, related network/DNS events and relevant application or email logs around the event.

## Notes / limitations

Sensor coverage and field population vary by OS and policy; verify in the Falcon Event Data Dictionary. This query has not been executed in your tenant.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
