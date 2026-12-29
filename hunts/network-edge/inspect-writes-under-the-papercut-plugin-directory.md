# Inspect writes under the PaperCut plugin directory

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261229-papercut-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-29 |
| Source | [PaperCut NG/MF Zero-Days Exploited in AI-Assisted Attacks: What Admins Need to Do Right Now](https://medium.com/@markkyle84/papercut-ng-mf-zero-days-exploited-in-ai-assisted-attacks-what-admins-need-to-do-right-now-2e5ffdfff369) (Medium / Markkyle, 28 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1505 Server Software Component (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win, Lin, Mac · Data sources: `FileCreateInfo†`, `*FileWritten†`, `NewExecutableWritten`, `NewScriptWritten` |
| Recommended window | 7d |
| Query cost | medium · **Hit confidence:** medium |

## Description

An unexpected PaperCut plugin may leave a file creation or write beneath server/lib-ext/ on an Application Server.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261229-papercut-01
// TITLE     : Inspect writes under the PaperCut plugin directory
// HYPOTHESIS: An unexpected PaperCut plugin may leave a file creation or write beneath server/lib-ext/ on an Application Server.
// ATT&CK    : T1505
// SOURCE    : https://medium.com/@markkyle84/papercut-ng-mf-zero-days-exploited-in-ai-assisted-attacks-what-admins-need-to-do-right-now-2e5ffdfff369
// AUTHOR    : krlplm
// =====================================================================
// [1] Use FileCreateInfo†, *FileWritten†, NewExecutableWritten, NewScriptWritten to retain event-level evidence.
#event_simpleName=/^([A-Za-z]{1,40}FileWritten|FileCreateInfo|NewExecutableWritten|NewScriptWritten)$/
// VERIFY FIELD: FileCreateInfo† and *FileWritten† coverage for TargetFileName and ContextProcessId in Event Data Dictionary.
// TELEMETRY: Confirm collection for non-executable files under the active sensor policy.
// [2] Allow device paths and nested plugin files without assuming an extension.
| regex(regex="(^|[^A-Za-z0-9])server[^A-Za-z0-9]lib-ext[^A-Za-z0-9].+", field=TargetFileName, flags="i")
// Keep the newest 10,000 matches and format UTC time for cross-log comparison.
// Retain events without tenant names and display TargetFileName with the pivot fields.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, TargetFileName, ContextProcessId], limit=10000)
```

## Tuning / false positives

- Restrict the search to confirmed PaperCut Application Server sensors. Compare the writer and full path against approved plugin installations and upgrades. Exclude only reviewed maintenance intervals.

## Validation

- Remove [2] and confirm a recorded plugin deployment includes the directory in TargetFileName.

## Triage / next pivots

- Resolve the writer, compare the file with a trusted deployment and check the next service start.

## Notes / limitations

- The directory is a warning sign. Verify the installation root and whether PaperCut loaded the file.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
