# Find writes to ZQAgent persistence locations

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261124-zqagent-03` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-11-24 |
| Report / topic | NVISO Labs — ARTEX leads to persistent ZQAgent backdoor |
| Source | [ARTEX leads to persistent ZQAgent backdoor](https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/) (NVISO Labs, 2026-11-23) · **CVE:** n/a |
| MITRE ATT&CK | T1543.002 Systemd Service; T1053.003 Cron (source-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `FileCreateInfo`†; Linux file telemetry |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | low |

## Description

If ZQAgent installed persistence, Linux file telemetry may show a service unit or cron file written in the reported locations.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261124-zqagent-03
// TITLE     : Find writes to ZQAgent persistence locations
// HYPOTHESIS: If ZQAgent installed persistence, Linux file telemetry may show a service unit or cron file written in the reported locations.
// ATT&CK    : T1543.002 Systemd Service; T1053.003 Cron (source-mapped)
// SOURCE    : https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: FileCreateInfo† and TargetFileName on Linux in Event Data Dictionary.
// TELEMETRY: Generic file creation may depend on sensor and policy.
#event_simpleName=FileCreateInfo event_platform=Lin
// Behavioral paths are persistence locations, not report IOC filenames.
| TargetFileName=/(^\/etc\/systemd\/system\/[^\/]+\.service$|\/\.config\/systemd\/user\/[^\/]+\.service$|^\/etc\/cron\.d\/[^\/]+$)/i
// Preserve the writer for a process pivot.
| table([@timestamp, aid, ComputerName, TargetFileName, ContextProcessId], limit=1000)
```

## Tuning / false positives

- System administration and package installation commonly write these paths; exclude known writers only after attribution.

## Validation

- Remove the path filter and confirm Linux FileCreateInfo† events and TargetFileName exist. Check syntax in Falcon over 1h and use `fieldset()` to confirm fields.

## Triage / next pivots

- Resolve the writer using aid and ContextProcessId; inspect the unit or cron contents and correlate service commands and logons ±1h.

## Notes / limitations

- A file event does not expose the reported description, ExecStart or @reboot content; user crontab writes may be elsewhere. Zero hits do not establish absence.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
