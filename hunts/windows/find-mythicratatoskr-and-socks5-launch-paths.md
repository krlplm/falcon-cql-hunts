# Find MythicRatatoskr and SOCKS5 launch paths

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261222-mythicratatoskr-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-22 |
| Source | [MythicRatatoskr: An Yggdrasil-enabled backdoor deployed in a UAC-0099-Sandworm collaboration](https://www.eset.com/blog/en/research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration/) (ESET, 22 Oct 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1543.003 Windows Service, T1090.001 Internal Proxy |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=ProcessRollup2` |
| Recommended window | 30d |
| Query cost | medium · **Hit confidence:** medium |

## Description

The backdoor or its companion proxy may execute from the exact System32, Downloads, application or profile locations in ESET’s host tables.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261222-mythicratatoskr-01
// TITLE     : Find MythicRatatoskr and SOCKS5 launch paths
// HYPOTHESIS: The backdoor or its companion proxy may execute from the exact System32, Downloads, application or profile locations in ESET’s host tables.
// ATT&CK    : T1543.003, T1090.001
// SOURCE    : https://www.eset.com/blog/en/research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration/
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope to Windows ProcessRollup2 events for mythicratatoskr.
#event_simpleName=ProcessRollup2 event_platform=Win
// [2] Keep installation paths paired with their images to suppress unrelated updaters.
| regex(regex="[^A-Za-z0-9](Windows[^A-Za-z0-9]System32[^A-Za-z0-9](updater|krbtman|windowsdefendersvc)|Microsoft[^A-Za-z0-9]OneDrive[^A-Za-z0-9]OneDriveLiveUpdater|Program Files [(]x86[)][^A-Za-z0-9]microsoft[.]net[^A-Za-z0-9]adomd[.]net[^A-Za-z0-9]110[^A-Za-z0-9]applicationasphost|OFFICE2010[^A-Za-z0-9]Utilities[^A-Za-z0-9]Act64|Downloads[^A-Za-z0-9](WindowsDefenderSvc|ieupdate|ie|krbtman)|AppData[^A-Za-z0-9]Local[^A-Za-z0-9](Internet Explorer[^A-Za-z0-9])?ieupdate|SMBCache[^A-Za-z0-9]nbtresolver)[.]exe$", field=ImageFileName, flags="i")
// [3] Keep the newest 10,000 hits before formatting UTC time.
// [4] Attach the latest tenant name without dropping unmatched sensors, then project evidence.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, CommandLine, FileName, ImageFileName, ParentBaseFileName, SHA256HashData, MD5HashData, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

- Check approved legacy utilities and update clients against known hashes.

## Validation

- Run [1] alone over 1h and inspect `fieldset()` for FileName and CommandLine before restoring [2]. Missing telemetry can hide hits.

## Triage / next pivots

- Inspect the ieupdate service and correlate TargetProcessId with peer connections or the loopback listener.

## Notes / limitations

- krbtman.exe served both roles. The path alone cannot distinguish them.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
