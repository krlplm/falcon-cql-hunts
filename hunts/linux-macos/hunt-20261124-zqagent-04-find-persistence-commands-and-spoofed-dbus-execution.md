# Find persistence commands and spoofed dbus execution

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261124-zqagent-04` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-11-24 |
| Report / topic | NVISO Labs — ARTEX leads to persistent ZQAgent backdoor |
| Source | [ARTEX leads to persistent ZQAgent backdoor](https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/) (NVISO Labs, 2026-11-23) · **CVE:** n/a |
| MITRE ATT&CK | T1543.002 Systemd Service; T1053.003 Cron; T1036.005 Match Legitimate Name or Location (analyst-mapped for masquerading) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | low |

## Description

If ZQAgent enables persistence or runs under its spoofed argv, Linux process events will show systemctl daemon-reload, loginctl enable-linger or crontab activity, or the exact dbus-daemon session command line reported by NVISO coming from a binary that is not /usr/bin/dbus-daemon.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261124-zqagent-04
// TITLE     : Find persistence commands and spoofed dbus execution
// HYPOTHESIS: If ZQAgent enables persistence or runs under its spoofed argv, Linux process events will show systemctl daemon-reload, loginctl enable-linger or crontab activity, or the exact dbus-daemon session command line reported by NVISO coming from a binary that is not /usr/bin/dbus-daemon.
// ATT&CK    : T1543.002 Systemd Service; T1053.003 Cron; T1036.005 Match Legitimate Name or Location (analyst-mapped for masquerading)
// SOURCE    : https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/
// AUTHOR    : krlplm
// =====================================================================
// Scope to Linux process launches.
#event_simpleName=ProcessRollup2 event_platform=Lin
// No FileName prefilter: ZQAgent spoofs its argv as dbus-daemon, so its real FileName/ImageFileName differ.
// Behavioral command patterns from the article; these are not IOC filenames.
| case {
    FileName=/^systemctl$/i CommandLine=/daemon-reload/i | activity := "systemd reload";
    FileName=/^loginctl$/i CommandLine=/enable-linger/i | activity := "linger";
    FileName=/^crontab$/i | activity := "crontab";
    CommandLine=/dbus-daemon\s+--session\s+--address=systemd:\s+--nofork\s+--nopidfile\s+--systemd-activation\s+--syslog-only/i ImageFileName!=/^\/usr\/bin\/dbus-daemon$/i | activity := "dbus argv spoof (image path mismatch)";
    *;
  }
// Keep candidates for process-tree and path review.
| activity=*
| table([@timestamp, aid, ComputerName, UserName, FileName, ImageFileName, CommandLine, ParentBaseFileName, TargetProcessId, ParentProcessId, activity], limit=1000)
```

## Tuning / false positives

- These commands and genuine dbus sessions are common; baseline by host, user and parent before exclusions.

## Validation

- Remove the case and activity filters to check process and command-line coverage. Check syntax in Falcon over 1h and use `fieldset()` to confirm fields.

## Triage / next pivots

- Inspect the process tree, persistence files and network events using aid and process IDs; review logons ±1h.

## Notes / limitations

- Spoofed argv or memfd execution may be represented differently or missed; command hits do not prove the ZQAgent service or cron content.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
