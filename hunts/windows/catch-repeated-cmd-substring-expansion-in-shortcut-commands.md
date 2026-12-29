# Catch repeated CMD substring expansion in shortcut commands

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261229-genians-narwhalrat-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-29 |
| Source | [MS 사칭 피싱과 Dead-drop C2 기반 APT37 NarwhalRAT 분석](https://gsc.genians.com/ms-%EC%82%AC%EC%B9%AD-%ED%94%BC%EC%8B%B1%EA%B3%BC-dead-drop-c2-%EA%B8%B0%EB%B0%98-apt37-narwhalrat-%EB%B6%84%EC%84%9D-532ff9fd9f62) (Genians Security Center, 15 Jun 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1059.003 Windows Command Shell, T1027.010 Command Obfuscation (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium · **Hit confidence:** medium |

## Description

The malicious LNK may launch cmd.exe with repeated single-character environment substring references that reconstruct PowerShell commands.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261229-genians-narwhalrat-03
// TITLE     : Catch repeated CMD substring expansion in shortcut commands
// HYPOTHESIS: The malicious LNK may launch cmd.exe with repeated single-character environment substring references that reconstruct PowerShell commands.
// ATT&CK    : T1059.003, T1027.010
// SOURCE    : https://gsc.genians.com/ms-%EC%82%AC%EC%B9%AD-%ED%94%BC%EC%8B%B1%EA%B3%BC-dead-drop-c2-%EA%B8%B0%EB%B0%98-apt37-narwhalrat-%EB%B6%84%EC%84%9D-532ff9fd9f62
// AUTHOR    : krlplm
// =====================================================================
// [1] Use ProcessRollup2 to retain event-level evidence.
#event_simpleName=ProcessRollup2 event_platform=Win
// [2] Restrict to the command interpreter that expands the variables.
| FileName=/^cmd[.]exe$/i
// [3] Require three character selections while allowing the variable name and offsets to rotate.
| CommandLine=/(%[a-z0-9_]+:~-?[0-9]+,1%.*){3}/i
// Keep the newest 10,000 matches and format UTC time for cross-log comparison.
// Retain events without tenant names and display CommandLine with the pivot fields.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, CommandLine, FileName, ImageFileName, ParentBaseFileName, SHA256HashData, MD5HashData, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

- Legacy batch automation can use substring expansion. Raise three to five for noisy script hosts.

## Validation

- Check captured LNK command lines for repeated literal percent expressions. A single substring operation should fail [3].

## Triage / next pivots

- Inspect PowerShell descendants for ExecutionPolicy Bypass, the copied curl at AppData/Local/TempuARKK20.exe and KHjWFcsE.bat.

## Notes / limitations

- The reported TEMP concatenation lacks a separator before uARKK20.exe. Commands inside a BAT file may be absent from process arguments.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
