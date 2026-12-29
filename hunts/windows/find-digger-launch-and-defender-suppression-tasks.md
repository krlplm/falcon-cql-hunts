# Find Digger launch and Defender suppression tasks

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261229-unit42-rmm-05` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-29 |
| Source | [Abuse With RMMs: The Needle in a Haystack](https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/) (Unit 42, 28 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1053.005 Scheduled Task, T1562.001 Impair Defenses (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ScheduledTaskRegistered` |
| Recommended window | 7d |
| Query cost | low · **Hit confidence:** medium |

## Description

ScreenConnect-delivered scripts may register a WU_ task with eight hex digits or the recurring MS_DefOff task before Digger runs.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261229-unit42-rmm-05
// TITLE     : Find Digger launch and Defender suppression tasks
// HYPOTHESIS: ScreenConnect-delivered scripts may register a WU_ task with eight hex digits or the recurring MS_DefOff task before Digger runs.
// ATT&CK    : T1053.005, T1562.001
// SOURCE    : https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/
// AUTHOR    : krlplm
// =====================================================================
// [1] Use ScheduledTaskRegistered to retain event-level evidence.
#event_simpleName=ScheduledTaskRegistered event_platform=Win
// [2] Preserve registration evidence even after the one-shot task is deleted.
| regex(regex="(^|[^A-Za-z0-9_])(WU_[0-9a-f]{8}|MS_DefOff)$", field=TaskName, flags="i")
// Keep the newest 10,000 matches and format UTC time for cross-log comparison.
// Retain events without tenant names and display TaskName with the pivot fields.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, TaskName, TaskExecCommand, TaskExecArguments, TaskAuthor, TaskXml], limit=10000)
```

## Tuning / false positives

- Check update automation that uses hexadecimal task suffixes. Prioritize five-character executable stems or unexpected script actions.

## Validation

- Drop [2] and check TaskName and separate action fields against a known registration.

## Triage / next pivots

- Check TaskXml for triggers, then look for action execution and the WindowsCacheManager Run value on this aid.

## Notes / limitations

- Registration does not prove that the action ran. The separate Windows Security Policy task name needs supporting path evidence.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
