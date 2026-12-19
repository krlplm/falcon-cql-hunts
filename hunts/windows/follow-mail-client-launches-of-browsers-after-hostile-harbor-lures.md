# Follow mail-client launches of browsers after Hostile Harbor lures

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261218-hostileharbor-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-18 |
| Source | [Check Point, Hostile Harbor: The Phishing Kit That Takes Over Microsoft 365 Accounts in 18 Seconds](https://blog.checkpoint.com/email-security/hostile-harbor-the-phishing-kit-that-takes-over-microsoft-365-accounts-in-18-seconds/) (Check Point, mid-December 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1566.002 Spearphishing Link, T1204.001 Malicious Link (analyst-mapped) |
| CVE | — |
| Type | behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium · **Hit confidence:** low |

## Description

If a recipient opens a Hostile Harbor lure (employee handbook update, e-signature request, invoice or shared document, often from a compromised business contact) in a desktop mail client and clicks its link, a browser (chrome.exe, msedge.exe, firefox.exe) may start as a child of that mail client (outlook.exe, olk.exe, thunderbird.exe).

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261218-hostileharbor-02
// TITLE     : Follow mail-client launches of browsers after Hostile Harbor lures
// HYPOTHESIS: If a recipient opens a Hostile Harbor lure in a desktop mail client and clicks its link, a browser may start as a child of that mail client.
// ATT&CK    : T1566.002 Spearphishing Link, T1204.001 Malicious Link (analyst-mapped)
// SOURCE    : https://blog.checkpoint.com/email-security/hostile-harbor-the-phishing-kit-that-takes-over-microsoft-365-accounts-in-18-seconds/
// AUTHOR    : krlplm
// =====================================================================
// Scope: Windows process starts.
#event_simpleName=ProcessRollup2 event_platform=Win
// Generic click-through pivot (behavioral, not report IOCs); browser launches from mail clients are common.
| in(field="ParentBaseFileName", values=["outlook.exe","olk.exe","thunderbird.exe"], ignoreCase=true)
| in(field="FileName", values=["chrome.exe","msedge.exe","firefox.exe"], ignoreCase=true)
// Preserve event fields for triage and cap returned rows.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, ParentBaseFileName, FileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

Most hits are normal link clicks. Prioritize users named in email-security alerts for Hostile Harbor lures, and compare `CommandLine` (which may contain the opened URL) against the lure services in Hunt 1.

## Validation

Remove the parent and child filters and confirm `ProcessRollup2` exists for Windows hosts; check `ParentBaseFileName` population with `fieldset()`.

## Triage / next pivots

Use the browser `CommandLine` URL if present, then pivot on `aid` to `DnsRequest` (Hunt 1) and `NetworkConnectIP4` within minutes, and to Entra sign-in and authentication-method registration logs for the user.

## Notes / limitations

Links opened from webmail, Teams or mobile clients will not appear. The takeover itself (relayed sign-in through a residential proxy, authenticator registration via My Sign-Ins, often named NO_DEVICE) happens in Microsoft cloud identity logs, not on the endpoint. This query has not been executed in your tenant.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
