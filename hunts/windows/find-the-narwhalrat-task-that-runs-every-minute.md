# Find the NarwhalRAT task that runs every minute

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261229-genians-narwhalrat-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-29 |
| Source | [MS 사칭 피싱과 Dead-drop C2 기반 APT37 NarwhalRAT 분석](https://gsc.genians.com/ms-%EC%82%AC%EC%B9%AD-%ED%94%BC%EC%8B%B1%EA%B3%BC-dead-drop-c2-%EA%B8%B0%EB%B0%98-apt37-narwhalrat-%EB%B6%84%EC%84%9D-532ff9fd9f62) (Genians Security Center, 15 Jun 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1053.005 Scheduled Task, T1059.006 Python (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ScheduledTaskRegistered` |
| Recommended window | 7d |
| Query cost | low · **Hit confidence:** high |

## Description

The installation batch file may register MicrosoftUserInterfacePicturesUpdateTackMachine or an action running userscreen.exe against config.cat.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261229-genians-narwhalrat-04
// TITLE     : Find the NarwhalRAT task that runs every minute
// HYPOTHESIS: The installation batch file may register MicrosoftUserInterfacePicturesUpdateTackMachine or an action running userscreen.exe against config.cat.
// ATT&CK    : T1053.005, T1059.006
// SOURCE    : https://gsc.genians.com/ms-%EC%82%AC%EC%B9%AD-%ED%94%BC%EC%8B%B1%EA%B3%BC-dead-drop-c2-%EA%B8%B0%EB%B0%98-apt37-narwhalrat-%EB%B6%84%EC%84%9D-532ff9fd9f62
// AUTHOR    : krlplm
// =====================================================================
// [1] Use ScheduledTaskRegistered to retain event-level evidence.
#event_simpleName=ScheduledTaskRegistered event_platform=Win
// [2] Keep the published Tack spelling and also catch renamed tasks with the same action pair.
| (TaskName=/(^|[^a-z0-9_])MicrosoftUserInterfacePicturesUpdateTackMachine$/i OR (TaskExecCommand=/(^|[^a-z0-9_.-])userscreen[.]exe[^a-z0-9]?$/i AND TaskExecArguments=/(^|[^a-z0-9_.-])config[.]cat([^a-z0-9_.-]|$)/i))
// Keep the newest 10,000 matches and format UTC time for cross-log comparison.
// Retain events without tenant names and display TaskName with the pivot fields.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, TaskName, TaskExecCommand, TaskExecArguments, TaskAuthor, TaskXml], limit=10000)
```

## Tuning / false positives

- Validate any approved account-picture automation against the full action path and author.

## Validation

- Remove [2] to check the parser splits action and arguments. Verify the task name against the original spelling.

## Triage / next pivots

- Check TaskXml for one-minute repetition and confirm execution from Users/Public/AccountPictures/UserInerfacePicture. Look for ProgramData/GoogleDriveUpdateCheck/AccountConfig.cat writes.

## Notes / limitations

- The source spells the directory UserInerfacePicture. The query matches registrations. Verify the one-minute interval in the trigger. Existing tasks can execute without a fresh registration.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
