# Find gdb attachment and SUID changes to env

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261121-vcenter-03` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-21 |
| Report / topic | Brent Hachey — A Threat Hunt Report for the VMware vCenter Zero Day Exploited by ARMORY CASTLE |
| Source | [Brent Hachey — A Threat Hunt Report for the VMware vCenter Zero Day Exploited by ARMORY CASTLE](https://medium.com/@brent.hachey/a-threat-hunt-report-for-the-vmware-vcenter-zero-day-exploited-by-armory-castle-930fe121e4fa) · **CVE:** CVE-2026-123890 |
| MITRE ATT&CK | T1548.001, T1055.008 (analyst-mapped) |
| CVE | CVE-2026-123890 |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If the actor escalated by setting SUID on /bin/env via gdb, the same host will show gdb attaching to a process and a chmod u+s on /bin/env in a short window.

## Query

```cql
// HUNT-ID: CTI-20261121-vcenter-03
// TITLE: Find gdb attachment and SUID changes to env
// HYPOTHESIS: If the actor escalated by setting SUID on /bin/env via gdb, the same host will show gdb attaching to a process and a chmod u+s on /bin/env in a short window.
// ATT&CK: T1548.001, T1055.008
// SOURCE: https://medium.com/@brent.hachey/a-threat-hunt-report-for-the-vmware-vcenter-zero-day-exploited-by-armory-castle-930fe121e4fa
// AUTHOR    : krlplm
// Scope and filter relevant telemetry, then present investigation pivots.
#event_simpleName=ProcessRollup2 event_platform=Lin
// Candidate commands on the same host and 30-minute bucket; inspect ordering.
| case {
    FileName=/^gdb$/i CommandLine=/(^|\s)(-p\s+[0-9]+|attach\s+[0-9]+)/i | kind := "gdb attach";
    FileName=/^(chmod|sh|bash|dash)$/i CommandLine=/chmod\s+(u\+s|4755)\s+\/bin\/env/i | kind := "chmod env";
    *;
  }
| kind=*
| window := @timestamp - (@timestamp % 1800000)
| groupBy([aid, window], function=[count(kind, distinct=true, as=kinds), collect([kind, @timestamp, CommandLine, UserName, ComputerName], limit=30, separator=" | ")], limit=max)
| kinds=2
| table([aid, window, kinds, kind, CommandLine, UserName, ComputerName], limit=1000)
```

## Tuning / false positives

- Baseline the relevant systems, expected tools and traffic; refine exclusions by verified process and host identity.

## Validation

- Run a short-window telemetry control with filters removed and `fieldset()`; validate syntax and, where safe, a positive test in the tenant.

## Triage / next pivots

- Review the process tree by `aid` and Falcon process ID, associated DNS/network and file activity, and relevant account activity around the event.

## Notes / limitations

- This candidate requires both visible commands, and can miss in-process gdb chmod, adjacent buckets, or truncated command lines. Inspect gdb alone as a separate pivot.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
