# Correlate PDF browser launches with staging and Microsoft DNS

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261021-levelblue-wazza-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-21 |
| Report / topic | LevelBlue SpiderLabs — Inside Wazza |
| Source | [Inside Wazza: A Newly Observed Device Code Phishing Kit Targeting Microsoft 365 Accounts](https://www.levelblue.com/blogs/spiderlabs-blog/inside-wazza-a-newly-observed-device-code-phishing-kit-targeting-microsoft-365-accounts) (LevelBlue SpiderLabs, Cris Tomboc and Kevin Adriano, 2026-10-20) · **CVE:** n/a |
| MITRE ATT&CK | T1204.001 Malicious Link, T1566.001 Spearphishing Attachment (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=DnsRequest`, `#event_simpleName=ProcessRollup2` |
| Recommended window | 1h initially; expand to 24h |
| Query cost | high |
| Hit confidence | low |

## Description

If a PDF interaction leads into device code phishing, we expect a PDF-associated browser launch followed within ten minutes by staging and Microsoft login DNS.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261021-levelblue-wazza-03
// TITLE     : Correlate PDF browser launches with staging and Microsoft DNS
// HYPOTHESIS: If a PDF interaction leads into device code phishing, we expect a PDF-associated browser launch followed within ten minutes by staging and Microsoft login DNS.
// ATT&CK    : T1204.001 Malicious Link, T1566.001 Spearphishing Attachment
// SOURCE    : https://www.levelblue.com/blogs/spiderlabs-blog/inside-wazza-a-newly-observed-device-code-phishing-kit-targeting-microsoft-365-accounts
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope DNS; this query does not inspect HTTP or identity events.
#event_simpleName=DnsRequest event_platform=Win
// [2] Keep generic staging destinations and the article's Microsoft login hostname.
| DomainName=/(\.workers\.dev|\.eu|^login\.microsoftonline\.com)\.?$/i
// [3] Join DNS to a browser launched with PDF context; executable lists are behavioral, not report IOCs.
| join(query={
    #event_simpleName=ProcessRollup2 event_platform=Win
    // Narrow to browsers before inspecting launch arguments.
    | FileName=/^(chrome|msedge|firefox|brave|opera)\.exe$/i
    // PDF parent or argument provides document context, not proof of a phishing lure.
    | (ParentBaseFileName=/^(acrord32|acrobat|foxitpdfreader|sumatrapdf)\.exe$/i OR CommandLine=/\.pdf(["\s?]|$)/i)
    // Preserve launch time in milliseconds for comparison with DNS timestamps.
    | pdfStartMs := @timestamp
  }, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[ComputerName, UserName, FileName, ParentBaseFileName, CommandLine, pdfStartMs], mode=inner)
// [4] Calculate elapsed time from the corresponding browser launch.
| elapsedMs := @timestamp - pdfStartMs
// [5] Require DNS at or after launch and within ten minutes.
| test(elapsedMs >= 0)
| test(elapsedMs <= 600000)
// [6] Require both destination classes from that same browser on that same host.
| selfJoinFilter(field=[aid, ContextProcessId, pdfStartMs], where=[{DomainName=/(\.workers\.dev|\.eu)\.?$/i}, {DomainName=/^login\.microsoftonline\.com\.?$/i}])
// [7] Retain event timestamps so analysts can inspect the actual DNS order.
| table([@timestamp, aid, ComputerName, UserName, ContextProcessId, FileName, ParentBaseFileName, CommandLine, DomainName, pdfStartMs, elapsedMs], limit=1000)
```

## Tuning / false positives

- Normal PDF links, .eu sites and Microsoft sign-ins can coexist. Tune the ten-minute interval and PDF reader list; check source IOC matches during triage.

## Validation

- Establish DNS/PR2 coverage without the correlation filters and check fields with fieldset(). Inspect a benign PDF/browser launch, its Falcon process IDs and elapsedMs. Confirm both destination classes survive. Console syntax/runtime validation remains required; these queries have not been executed in a tenant.

## Triage / next pivots

- Pivot on aid + ContextProcessId to PR2 TargetProcessId and its parent tree. Review NetworkConnectIP4 from the same process and host logons ±1h. Correlate email, proxy and Entra identity records for the affected user; do not infer authentication success from DNS.

## Notes / limitations

- Both DNS classes must originate from the launched browser. Existing-browser reuse, separate network subprocesses, DNS caching and browser PDF rendering can evade this. DNS classes co-occur after launch; their relative order is not enforced. // UNVERIFIED: correlate() sequence syntax/tenant availability was not established offline; confirmed join() and selfJoinFilter() provide this bounded alternative.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
