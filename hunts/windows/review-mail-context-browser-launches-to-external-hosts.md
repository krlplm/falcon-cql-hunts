# Review mail-context browser launches to external hosts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261116-m365-outage-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-16 |
| Report / topic | Medium / MAG212 CYBER — Microsoft 365 Outage Phishing: EX1550543 Lures and KQL Hunts |
| Source | [Microsoft 365 Outage Phishing: EX1550543 Lures and KQL Hunts](https://medium.com/@letvoip_13679/microsoft-365-outage-phishing-ex1550543-lures-and-kql-hunts-f4cca082cc14) (Medium / MAG212 CYBER, 2026-11-15) · **CVE:** n/a |
| MITRE ATT&CK | T1204.001 Malicious Link (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=ProcessRollup2` |
| Recommended window | 2026-11-12 through 2026-11-16; start with 24 hours |
| Query cost | medium |
| Hit confidence | low |

## Description

If a user follows a mail link that starts a browser process, Windows process telemetry may show mail context and a URL argument.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261116-m365-outage-03
// TITLE     : Review mail-context browser launches to external hosts
// HYPOTHESIS: If a user follows a mail link that starts a browser process, Windows process telemetry may show mail context and a URL argument.
// ATT&CK    : T1204.001 Malicious Link
// SOURCE    : https://medium.com/@letvoip_13679/microsoft-365-outage-phishing-ex1550543-lures-and-kql-hunts-f4cca082cc14
// AUTHOR    : krlplm
// =====================================================================

#event_simpleName=ProcessRollup2 event_platform=Win // Scope Windows process launches.
| @timestamp >= 1794441600000 // Focus on the outage campaign window selected in the UI.
| in(field=FileName, values=["msedge.exe","chrome.exe","firefox.exe"], ignoreCase=true) // Generic browser names: behavioral, not report IOCs.
| in(field=ParentBaseFileName, values=["OUTLOOK.EXE","olk.exe","msedge.exe","chrome.exe","firefox.exe"], ignoreCase=true) // Include desktop Outlook and possible browser-hosted mail context.
| CommandLine=/https?:\/\/(?<clickedHost>[a-z0-9.-]+)([:\/\s"?#]|$)/i // Extract a URL hostname from a process argument, not HTTP telemetry.
| clickedHost!=/(^|\.)(microsoft|microsoftonline|office|office365|outlook|live)\./i // Generic Microsoft service-label exclusion; incomplete, validate tenant allowlists.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ParentProcessId, FileName, TargetProcessId, clickedHost, CommandLine], limit=1000) // Keep evidence needed to verify parent and user context.
```

## Tuning / false positives

- Needs tuning: browser-parent launches include ordinary browsing. Confirm browser-hosted Outlook context manually and prioritize recipients from hunt [CTI-20261116-m365-outage-02](../identity-cloud/find-reported-senders-and-outage-themed-mail-lures.md). Extend approved Microsoft service exclusions from the tenant baseline; excluded hosts are not proof of safety.

## Validation

- Remove parent and URL filters to check browser execution coverage; verify fields and test parsing on benign URL arguments in the console. No production execution was performed.

## Triage / next pivots

- Inspect parent PR2 using aid + ParentProcessId → TargetProcessId; correlate mail receipt and click evidence, then inspect same-process DNS/network activity.

## Notes / limitations

- Behavioral names are not source artifacts. Existing browser reuse, brokered launches and in-tab navigation often produce no new PR2 URL. A browser parent does not establish webmail use. The first matched URL is only an argument; URL parsing can miss unusual authorities. Falcon has no HTTP URL/UA telemetry; HTTP URL/UA IOC matching belongs only in proxy/WAF notes, and the article supplies none.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
