# Find non-mail-client SMTP connections

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261113-snakekeylogger-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-13 |
| Report / topic | ASEC — SnakeKeylogger |
| Source | [Beware of phishing emails disguised as quote requests (SnakeKeylogger)](https://asec.ahnlab.com/en/96495/) · **CVE:** n/a |
| MITRE ATT&CK | T1048 Exfiltration Over Alternative Protocol, T1071.003 Mail Protocols (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `NetworkConnectIP4` + `ProcessRollup2` |
| Recommended window | 24h |
| Query cost | high |
| Hit confidence | medium |

## Description

If SnakeKeylogger sends stolen data over SMTP from a disguised process, we expect SMTP-port connections from processes outside reviewed mail clients.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261113-snakekeylogger-03
// TITLE     : Find non-mail-client SMTP connections
// HYPOTHESIS: SnakeKeylogger sends stolen data over SMTP from a disguised process, we expect SMTP-port connections from processes outside reviewed mail clients.
// ATT&CK    : T1048 Exfiltration Over Alternative Protocol, T1071.003 Mail Protocols
// SOURCE    : https://asec.ahnlab.com/en/96495/
// AUTHOR    : krlplm
// =====================================================================
#event_simpleName=NetworkConnectIP4 event_platform=Win Protocol=6 // Scope outbound TCP SMTP candidates.
| in(field=RemotePort, values=["25","587","465"]) // Generic SMTP/submission ports, not report IOCs.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[ComputerName, UserName, ParentBaseFileName, FileName, ImageFileName, CommandLine], mode=inner) // Attribute on sensor ID and Falcon PID, never OS PID.
| FileName=* // Require attribution before baseline exclusions.
| !in(field=FileName, values=["outlook.exe","thunderbird.exe"], ignoreCase=true) // Generic initial mail-client baseline; review paths before expanding.
| table([@timestamp, aid, ComputerName, #event_simpleName, ContextProcessId, LocalPort, RemoteAddressIP4, RemotePort, UserName, ParentBaseFileName, FileName, ImageFileName, CommandLine], limit=1000) // Preserve stable analyst columns and bounded output.
```

## Tuning / false positives

- Alerting, backup and application mailers can match. Tune by reviewed parent/image path and aid. Basename exclusions can hide masquerading; rerun without exclusions during incident review.

## Validation

- Run the event/platform scope alone over 1h with `| fieldset()`; confirm required fields and nonzero telemetry. Restore filters and check Falcon editor syntax, volume and any join truncation warnings. A zero result can reflect missing telemetry. No live tenant execution or positive test was performed locally.

## Triage / next pivots

- Link `aid` + `ContextProcessId` to process `aid` + `TargetProcessId`, or inspect the returned process and its parent via ParentProcessId. Pivot to DNS, network, file writes and logons on that aid ±1h; retain original artifacts for review.

## Notes / limitations

- Prioritize aspnet_compiler.exe and PowerShell ancestry reported by ASEC. Connections alone establish neither exfiltrated data nor SMTP payload contents. Hollowing retains legitimate on-disk identity. Telegram is described as a capability but no Telegram destination IOC is supplied.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
