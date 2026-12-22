# Locate RandReaper staging writes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261222-randreaper-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-22 |
| Source | [RandReaper: UEFI wiper targets an Israeli company](https://www.eset.com/blog/en/research/randreaper-uefi-wiper-targets-israeli-company/) (ESET, 16 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1542.003 Bootkit, T1561.001 Disk Content Wipe |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=/^(NewExecutableWritten\|NewScriptWritten\|[A-Za-z]{1,40}FileWritten\|FileCreateInfo)$/` (FileCreateInfo† and other file writes† depend on policy) |
| Recommended window | 30d |
| Query cost | high · **Hit confidence:** medium |

## Description

Rusty Boots staging may leave the Outlook installer on a desktop or a loose uefi_eraser.efi outside the EFI partition.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261222-randreaper-01
// TITLE     : Locate RandReaper staging writes
// HYPOTHESIS: Rusty Boots staging may leave the Outlook installer on a desktop or a loose uefi_eraser.efi outside the EFI partition.
// ATT&CK    : T1542.003, T1561.001
// SOURCE    : https://www.eset.com/blog/en/research/randreaper-uefi-wiper-targets-israeli-company/
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope to Windows file creation and write events for randreaper.
#event_simpleName=/^(NewExecutableWritten|NewScriptWritten|[A-Za-z]{1,40}FileWritten|FileCreateInfo)$/ event_platform=Win
// VERIFY FIELD: FileCreateInfo† and other *FileWritten† events in Event Data Dictionary.
// TELEMETRY: File creation coverage depends on sensor and policy.
// [2] Preserve the desktop constraint for the installer and cover all observed wiper locations.
| regex(regex="[^A-Za-z0-9](Desktop[^A-Za-z0-9]Outlook_Installer[.]exe|uefi_eraser[.]efi)$", field=TargetFileName, flags="i")
// [3] Keep the newest 10,000 hits before formatting UTC time.
// [4] Attach the latest tenant name without dropping unmatched sensors, then project evidence.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, TargetFileName, ContextProcessId], limit=10000)
```

## Tuning / false positives

- Check approved mail installers and firmware labs.

## Validation

- Run [1] alone over 1h and inspect `fieldset()` for TargetFileName before restoring [2]. Missing telemetry can hide hits.

## Triage / next pivots

- Resolve the writer via aid and ContextProcessId and check for received_file.png and boot changes.

## Notes / limitations

- Staging alone cannot establish that Secure Boot allowed execution.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
