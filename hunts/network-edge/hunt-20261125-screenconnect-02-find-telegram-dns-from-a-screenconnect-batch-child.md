# Find Telegram DNS from a ScreenConnect batch child

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261125-screenconnect-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-25 |
| Report / topic | Pentester Club, ScreenConnect Under Attack: Critical Flaw Puts MSP Technician PCs at Risk |
| Source | [Pentester Club, ScreenConnect Under Attack: Critical Flaw Puts MSP Technician PCs at Risk](https://medium.com/@pentesterclubpvtltd/screenconnect-under-attack-critical-flaw-puts-msp-technician-pcs-at-risk-aff9af6cf7e0) · **CVE:** CVE-2026-84869 |
| MITRE ATT&CK | T1071.001, T1105 (analyst-mapped) |
| CVE | CVE-2026-84869 |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: DnsRequest, ProcessRollup2 |
| Recommended window | 7d |
| Query cost | high |
| Hit confidence | low |

## Description

The reported batch contacted a Telegram bot; a batch process may resolve api.telegram.org after a ScreenConnect client launches cmd.exe.

## Query

```cql
// HUNT-ID: CTI-20261125-screenconnect-02
// TITLE: Find Telegram DNS from a ScreenConnect batch child
// HYPOTHESIS: The reported batch contacted a Telegram bot; a batch process may resolve api.telegram.org after a ScreenConnect client launches cmd.exe.
// ATT&CK: T1071.001, T1105 (analyst-mapped)
// SOURCE: https://medium.com/@pentesterclubpvtltd/screenconnect-under-attack-critical-flaw-puts-msp-technician-pcs-at-risk-aff9af6cf7e0
// AUTHOR    : krlplm
// VERIFY FIELD: api.telegram.org is a generic Telegram API host, not named in the article; validate actual DNS and client executable naming.
// [1] Select generic Telegram API DNS, not a reported IOC.
#event_simpleName=DnsRequest event_platform=Win
| DomainName=/^api\.telegram\.org$/i
// [2] Attribute to the direct cmd child of a ScreenConnect client.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win FileName=/^cmd\.exe$/i ParentBaseFileName=/^screenconnect[^\\]{0,150}\.exe$/i CommandLine=/(^|[\\\/\s" ])update(_[0-9a-f]{8})?\.bat(["\s]|$)/i}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[FileName, CommandLine, ParentBaseFileName, ParentProcessId], mode=inner)
// [3] Return the DNS and process context.
| table([@timestamp, aid, ComputerName, DomainName, ContextProcessId, ParentBaseFileName, ParentProcessId, FileName, CommandLine], limit=1000)
```

## Tuning / false positives

- The article names a Telegram bot, not this hostname. Scripts often launch a separate downloader, so this direct-process join can miss the activity. Join truncation and DNS caching also reduce coverage.

## Validation

- Run the event and platform scope without the behavioral or IOC filter and use `fieldset()` to confirm expected fields and telemetry before interpreting zero results.

## Triage / next pivots

- Pivot by `aid` and process IDs to the process tree, DNS, network and file activity, and review host logons within ±1 hour.

## Notes / limitations

- Telemetry depends on sensor platform, policy, retention and process visibility; corroborate hits with relevant application or network logs.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
