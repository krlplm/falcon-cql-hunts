# Detect recursive xcopy staging under Users/Public

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261229-genians-narwhalrat-05` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-29 |
| Source | [MS 사칭 피싱과 Dead-drop C2 기반 APT37 NarwhalRAT 분석](https://gsc.genians.com/ms-%EC%82%AC%EC%B9%AD-%ED%94%BC%EC%8B%B1%EA%B3%BC-dead-drop-c2-%EA%B8%B0%EB%B0%98-apt37-narwhalrat-%EB%B6%84%EC%84%9D-532ff9fd9f62) (Genians Security Center, 15 Jun 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1025 Data from Removable Media, T1074.001 Local Data Staging (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium · **Hit confidence:** medium |

## Description

NarwhalRAT’s usb2local routine may issue xcopy with the reported seven switches and a public staging subdirectory.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261229-genians-narwhalrat-05
// TITLE     : Detect recursive xcopy staging under Users/Public
// HYPOTHESIS: NarwhalRAT’s usb2local routine may issue xcopy with the reported seven switches and a public staging subdirectory.
// ATT&CK    : T1025, T1074.001
// SOURCE    : https://gsc.genians.com/ms-%EC%82%AC%EC%B9%AD-%ED%94%BC%EC%8B%B1%EA%B3%BC-dead-drop-c2-%EA%B8%B0%EB%B0%98-apt37-narwhalrat-%EB%B6%84%EC%84%9D-532ff9fd9f62
// AUTHOR    : krlplm
// =====================================================================
// [1] Use ProcessRollup2 to retain event-level evidence.
#event_simpleName=ProcessRollup2 event_platform=Win
// [2] Require the copy command as a token even when a shell holds the command string.
| CommandLine=/(^|[^a-z0-9_.-])xcopy([.]exe)?([^a-z0-9_.-]|$)/i
// [3] Check the reported switch sequence, including quiet and hidden-file copying.
| regex(regex="/s +/e +/y +/c +/q +/h +/b([^a-z0-9]|$)", field=CommandLine, flags="i")
// [4] Require a child path under the public profile, independent of the random folder name.
| regex(regex="[^A-Za-z0-9]Users[^A-Za-z0-9]Public[^A-Za-z0-9][a-z0-9_-]+", field=CommandLine, flags="i")
// Keep the newest 10,000 matches and format UTC time for cross-log comparison.
// Retain events without tenant names and display CommandLine with the pivot fields.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, CommandLine, FileName, ImageFileName, ParentBaseFileName, SHA256HashData, MD5HashData, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

- Backup and migration jobs may use this switch set. Check the job owner and parent before excluding.

## Validation

- Check historical xcopy activity after removing [3]–[4]. Compare the switch order and destination on a matching command.

## Triage / next pivots

- Verify the public path is the destination. Check device mount records for the source volume and inspect subsequent uploads.

## Notes / limitations

- The source may also be a fixed path. Switch reordering or missing process arguments can hide the operation.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
