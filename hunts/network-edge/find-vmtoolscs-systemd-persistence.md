# Find vmtoolscs systemd persistence

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261121-vcenter-06` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-21 |
| Report / topic | Brent Hachey — A Threat Hunt Report for the VMware vCenter Zero Day Exploited by ARMORY CASTLE |
| Source | [Brent Hachey — A Threat Hunt Report for the VMware vCenter Zero Day Exploited by ARMORY CASTLE](https://medium.com/@brent.hachey/a-threat-hunt-report-for-the-vmware-vcenter-zero-day-exploited-by-armory-castle-930fe121e4fa) · **CVE:** CVE-2026-123890 |
| MITRE ATT&CK | T1543.002 (analyst-mapped) |
| CVE | CVE-2026-123890 |
| Type | IOC-based |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2, NewScriptWritten, FileCreateInfo†` |
| Recommended window | 30d, subject to retention |
| Query cost | medium |
| Hit confidence | medium |

## Description

If LAZYBONES persistence was installed, systemd unit or binary writes and commands will reference /usr/bin/vmtoolscs.

## Query

```cql
// HUNT-ID: CTI-20261121-vcenter-06
// TITLE: Find vmtoolscs systemd persistence
// HYPOTHESIS: If LAZYBONES persistence was installed, systemd unit or binary writes and commands will reference /usr/bin/vmtoolscs.
// ATT&CK: T1543.002
// SOURCE: https://medium.com/@brent.hachey/a-threat-hunt-report-for-the-vmware-vcenter-zero-day-exploited-by-armory-castle-930fe121e4fa
// AUTHOR    : krlplm
// Scope and filter relevant telemetry, then present investigation pivots.
// VERIFY FIELD: FileCreateInfo† and systemd unit write visibility.
#event_simpleName=/^(ProcessRollup2|NewScriptWritten|FileCreateInfo)$/ event_platform=Lin
| case {
    #event_simpleName=ProcessRollup2 CommandLine=/\/usr\/bin\/vmtoolscs/i | signal := "command";
    TargetFileName=/\/usr\/bin\/vmtoolscs$/i | signal := "binary write";
    TargetFileName=/\/(systemd\/system|systemd\/user)\/[^\/]+\.(service|timer)$/i | signal := "unit write: inspect content externally";
    *;
  }
| signal=*
| table([@timestamp, aid, ComputerName, UserName, FileName, CommandLine, TargetFileName, ContextProcessId, signal], limit=1000)
```

## Tuning / false positives

- Baseline the relevant systems, expected tools and traffic; refine exclusions by verified process and host identity.

## Validation

- Run a short-window telemetry control with filters removed and `fieldset()`; validate syntax and, where safe, a positive test in the tenant.

## Triage / next pivots

- Review the process tree by `aid` and Falcon process ID, associated DNS/network and file activity, and relevant account activity around the event.

## Notes / limitations

- File-write events do not expose unit contents. Review unit files and systemd journal externally to confirm ExecStart and the reported 50-minute restart.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
