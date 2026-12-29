# Trace IIS workers launching curl or controlling AnyDesk

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261229-unit42-rmm-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-29 |
| Source | [Abuse With RMMs: The Needle in a Haystack](https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/) (Unit 42, 28 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1505.003 Web Shell, T1105 Ingress Tool Transfer, T1219.002 Remote Desktop Software (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium · **Hit confidence:** medium |

## Description

The compromised IIS worker may spawn curl.exe or issue AnyDesk installation, password or removal commands directly or through cmd.exe.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261229-unit42-rmm-04
// TITLE     : Trace IIS workers launching curl or controlling AnyDesk
// HYPOTHESIS: The compromised IIS worker may spawn curl.exe or issue AnyDesk installation, password or removal commands directly or through cmd.exe.
// ATT&CK    : T1505.003, T1105, T1219.002
// SOURCE    : https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/
// AUTHOR    : krlplm
// =====================================================================
// [1] Use ProcessRollup2 to retain event-level evidence.
#event_simpleName=ProcessRollup2 event_platform=Win
// VERIFY FIELD: GrandParentBaseFileName† in Event Data Dictionary.
// [2] Include the command shell hop used by web shells.
| (ParentBaseFileName=/^w3wp[.]exe$/i OR (ParentBaseFileName=/^cmd[.]exe$/i AND GrandParentBaseFileName=/^w3wp[.]exe$/i))
// [3] Match the downloader or product token with a reported lifecycle switch.
| (FileName=/^curl[.]exe$/i OR (CommandLine=/(^|[^a-z0-9])AnyDesk([^a-z0-9]|$)/i AND CommandLine=/--(install|set-password|remove)([^a-z0-9-]|$)/i))
// Keep the newest 10,000 matches and format UTC time for cross-log comparison.
// Retain events without tenant names and display CommandLine with the pivot fields.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, CommandLine, FileName, ImageFileName, ParentBaseFileName, SHA256HashData, MD5HashData, TargetProcessId, ParentProcessId, GrandParentBaseFileName], limit=10000)
```

## Tuning / false positives

- Check documented web application downloads. Prioritize silent installs, password changes or removal close to an upload.

## Validation

- Drop [3] and verify direct IIS child events and a known shell-mediated grandchild.

## Triage / next pivots

- Correlate IIS uploads, AnyDesk service activity after removal, and SQLCMD execution on the host. Treat command lines as sensitive.

## Notes / limitations

- An IIS curl invocation alone is weak evidence. Missing grandparent data loses indirect launches. This query targets web shell activity, independent of later service startup.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
