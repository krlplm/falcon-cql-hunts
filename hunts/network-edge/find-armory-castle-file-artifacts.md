# Find ARMORY CASTLE file artifacts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261121-vcenter-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-21 |
| Report / topic | Brent Hachey — A Threat Hunt Report for the VMware vCenter Zero Day Exploited by ARMORY CASTLE |
| Source | [Brent Hachey — A Threat Hunt Report for the VMware vCenter Zero Day Exploited by ARMORY CASTLE](https://medium.com/@brent.hachey/a-threat-hunt-report-for-the-vmware-vcenter-zero-day-exploited-by-armory-castle-930fe121e4fa) · **CVE:** CVE-2026-123890 |
| MITRE ATT&CK | T1505.003, T1105 (analyst-mapped) |
| CVE | CVE-2026-123890 |
| Type | IOC-based |
| Platform / data source | Platform: Lin · Data sources: `NewScriptWritten, NewExecutableWritten, FileCreateInfo†` |
| Recommended window | 30d, subject to retention |
| Query cost | medium |
| Hit confidence | medium |

## Description

If ARMORY CASTLE staged tooling on a Linux host near vCenter, the reported web shells, /tmp tool paths, key/cert outputs or /usr/bin/vmtoolscs will be written there.

## Query

```cql
// HUNT-ID: CTI-20261121-vcenter-01
// TITLE: Find ARMORY CASTLE file artifacts
// HYPOTHESIS: If ARMORY CASTLE staged tooling on a Linux host near vCenter, the reported web shells, /tmp tool paths, key/cert outputs or /usr/bin/vmtoolscs will be written there.
// ATT&CK: T1505.003, T1105
// SOURCE: https://medium.com/@brent.hachey/a-threat-hunt-report-for-the-vmware-vcenter-zero-day-exploited-by-armory-castle-930fe121e4fa
// AUTHOR    : krlplm
// Scope and filter relevant telemetry, then present investigation pivots.
// VERIFY FIELD: FileCreateInfo† on Linux; ordinary files may not be recorded.
#event_simpleName=/^(NewScriptWritten|NewExecutableWritten|FileCreateInfo)$/ event_platform=Lin
| TargetFileName=/(^|\/)(ActiveSer\.jsp|u\.jsp|idp_key\.pem|trusted_cert_2\.pem|vmfs_browser\.py|o\.tar\.gz)$/i OR TargetFileName=/^\/tmp\/(sss|dbr|gdb_file|123|123\.rar|123\.key)$/i OR TargetFileName=/^\/usr\/bin\/vmtoolscs$/i
| table([@timestamp, aid, ComputerName, #event_simpleName, TargetFileName, ContextProcessId, SHA256HashData], limit=1000)
```

## Tuning / false positives

- Baseline the relevant systems, expected tools and traffic; refine exclusions by verified process and host identity.

## Validation

- Run a short-window telemetry control with filters removed and `fieldset()`; validate syntax and, where safe, a positive test in the tenant.

## Triage / next pivots

- Review the process tree by `aid` and Falcon process ID, associated DNS/network and file activity, and relevant account activity around the event.

## Notes / limitations

- Artifacts are credited by the report to Google/Mandiant; generic filenames require context.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
