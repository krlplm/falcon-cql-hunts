# Find Lattice temporary file artifacts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261211-lattice-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-11 |
| Report / topic | Lattice loader |
| Source | [Malwarebytes Lattice](https://www.malwarebytes.com/blog/threat-intel/2026/12/lattice-loader-uses-deno-to-deliver-rats-to-windows-pcs) (2026-12) |
| MITRE ATT&CK | T1055, T1105 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `FileCreateInfo, NewScriptWritten, NewExecutableWritten, PeFileWritten` · **Recommended window:** 30d · **Cost:** medium · **Hit confidence:** medium |
| Recommended window | 30d |
| Query cost | medium · **Hit confidence:** medium |

## Description

If Lattice creates its reported temporary or diagnostic files, a file-write event may record their names.

## Query

```cql
// HUNT-ID: CTI-20261211-lattice-03
// TITLE: Find Lattice temporary file artifacts
// HYPOTHESIS: If Lattice creates its reported temporary or diagnostic files, a file-write event may record their names.
// ATT&CK: T1055, T1105 (analyst-mapped)
// SOURCE: https://www.malwarebytes.com/blog/threat-intel/2026/12/lattice-loader-uses-deno-to-deliver-rats-to-windows-pcs
// AUTHOR    : krlplm
// Scope to relevant Falcon event types and platform.
in(field=#event_simpleName, values=["FileCreateInfo", "NewScriptWritten", "NewExecutableWritten", "PeFileWritten"])
| event_platform=Win
// VERIFY FIELD: FileCreateInfo† and TargetFileName in Event Data Dictionary; coverage is policy-dependent.
// Bound short names and the ten-character temporary suffix to avoid unrelated files.
| regex(regex="(^|[^A-Za-z0-9])(latt_wrap_dbg[.]log|latt_grid_err[.]log|latt_firstrun[.]log|latt_dbg[.]log|dec_trace[.]log|latt_pic_trace[.]log|[.]lattmp-[A-Za-z0-9]{10}|lattice-[0-9]{1,10}[.]tmp)$", field=TargetFileName, flags="i")
// Retain the newest matching events for analyst review.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, TargetFileName, FileName, SHA256HashData, ContextProcessId], limit=10000)
```

## Tuning / false positives

FileCreateInfo† and individual write categories may not capture all file types or transacted writes.

## Validation

In Falcon, test a short window, remove the indicator filters as a telemetry control, and use `fieldset()` to verify fields; validate with a known safe test event when available.

## Triage / next pivots

Review the process tree by `aid` and process IDs, related DNS, network and file events, and host logons around the hit.

## Notes / limitations

FileCreateInfo† and individual write categories may not capture all file types or transacted writes.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
