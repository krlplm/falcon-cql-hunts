# Find DarkVigil DLL placement in Sogou components

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261222-slippynunchucks-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-22 |
| Source | [SlippyNunchucks hijacks Sogou Input Method’s brand promotion mechanism to distribute malware](https://www.eset.com/blog/en/research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware/) (ESET, 04 Nov 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1574.001 DLL (side-loading; formerly T1574.002) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=/^(NewExecutableWritten\|PeFileWritten)$/` |
| Recommended window | 30d |
| Query cost | medium · **Hit confidence:** medium |

## Description

The malicious promotion configuration may place libcef.dll beside the disguised helper in Components or its versioned biz_center directory.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261222-slippynunchucks-03
// TITLE     : Find DarkVigil DLL placement in Sogou components
// HYPOTHESIS: The malicious promotion configuration may place libcef.dll beside the disguised helper in Components or its versioned biz_center directory.
// ATT&CK    : T1574.001
// SOURCE    : https://www.eset.com/blog/en/research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware/
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope to Windows NewExecutableWritten|PeFileWritten events for slippynunchucks.
#event_simpleName=/^(NewExecutableWritten|PeFileWritten)$/ event_platform=Win
// [2] Constrain the common CEF library to the reported component layouts.
| regex(regex="[^A-Za-z0-9]SogouInput[^A-Za-z0-9]Components[^A-Za-z0-9](biz_center[^A-Za-z0-9][0-9.]+[^A-Za-z0-9])?libcef[.]dll$", field=TargetFileName, flags="i")
// [3] Keep the newest 10,000 hits before formatting UTC time.
// [4] Attach the latest tenant name without dropping unmatched sensors, then project evidence.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, TargetFileName, FileName, SHA256HashData, ContextProcessId], limit=10000)
```

## Tuning / false positives

- Compare with clean Sogou releases and approved CEF updates.

## Validation

- Run [1] alone over 1h and inspect `fieldset()` for TargetFileName before restoring [2]. Missing telemetry can hide hits.

## Triage / next pivots

- Check the writer for SGTool.exe and inspect ImageHash loads by SogouComMgr.exe or biz_helper.exe. Verify the Adobe signer on the disguised helper.

## Notes / limitations

- Writes do not prove loading. Inspect product version and the component directory after updates.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
