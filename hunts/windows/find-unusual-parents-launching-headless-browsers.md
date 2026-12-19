# Find unusual parents launching headless browsers

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261101-talos-volta-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-01 |
| Report / topic | Cisco Talos — Appraisal by AI: Model-driven victim prioritization in the VOLTA infostealer |
| Source | [Appraisal by AI: Model-driven victim prioritization in the VOLTA infostealer](https://blog.talosintelligence.com/appraisal-by-ai-model-driven-victim-prioritization-in-the-volta-infostealer/) (Cisco Talos, 2026-10-31) · **CVE:** n/a |
| MITRE ATT&CK | T1539, T1555.003 (analyst-mapped; technique names in notes) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 24h initially; up to 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If VOLTA uses headless browser execution for cookie theft, we expect Chrome or Edge starts from parents outside a browser/developer baseline.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261101-talos-volta-03
// TITLE     : Find unusual parents launching headless browsers
// HYPOTHESIS: If VOLTA uses headless browser execution for cookie theft, we expect Chrome or Edge starts from parents outside a browser/developer baseline.
// ATT&CK    : T1539, T1555.003 (analyst-mapped)
// SOURCE    : https://blog.talosintelligence.com/appraisal-by-ai-model-driven-victim-prioritization-in-the-volta-infostealer/
// AUTHOR    : krlplm
// =====================================================================

// [1] Scope Windows process starts.
#event_simpleName=ProcessRollup2 event_platform=Win
// [2] Browser names are behavioral selectors, not report IOCs.
| in(field=FileName, values=["chrome.exe","msedge.exe"], ignoreCase=true)
// [3] Require the headless argument, including --headless=new; tolerate typographic dashes.
| CommandLine=/(^|\s)[–-][–-]headless(=[^\s"]+)?(\s|"|$)/i
// [4] Require parent attribution before judging it unusual.
| ParentBaseFileName=*
// EXCLUSIONS (2026-11-01 UTC): starter behavioral browser/dev names, not report IOCs.
// [5] Reduce routine automation; validate actual parent image paths during triage.
| !in(field=ParentBaseFileName, values=["chrome.exe","msedge.exe","firefox.exe","node.exe","python.exe","pythonw.exe","Code.exe","devenv.exe","chromedriver.exe","msedgedriver.exe"], ignoreCase=true)
// [6] Preserve user and process-tree evidence.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId, SHA256HashData], limit=1000)
```

## Tuning / false positives

- PDF generation, testing, and monitoring can legitimately launch headless browsers. Stage [5] is a starter baseline; replace broad name trust with approved parent image paths and aid after review.

## Validation

- Remove stages [3]–[5] for the browser-start control. On an authorized test host, launch a benign headless browser from an unlisted parent and check expected matching.
- Check all referenced fields with `fieldset()` and validate syntax in Falcon over 1h; review volume/runtime and peer-review the mapping. Tenant execution and positive tests remain pending: no Falcon access was used.

## Triage / next pivots

- Resolve ParentProcessId to parent PR2 TargetProcessId on the same aid. Inspect its path, hash, user, siblings, writes, and DNS.

## Notes / limitations

- Talos describes Chrome; Edge is the requested Chromium behavioral extension. Headless execution alone proves neither cookie theft nor successful App-Bound Encryption bypass. Missing-parent events require separate review. T1539 is Steal Web Session Cookie; T1555.003 is Credentials from Web Browsers.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
