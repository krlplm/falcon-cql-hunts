# Find reported tooling and staging commands

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261121-vcenter-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-21 |
| Report / topic | Brent Hachey — A Threat Hunt Report for the VMware vCenter Zero Day Exploited by ARMORY CASTLE |
| Source | [Brent Hachey — A Threat Hunt Report for the VMware vCenter Zero Day Exploited by ARMORY CASTLE](https://medium.com/@brent.hachey/a-threat-hunt-report-for-the-vmware-vcenter-zero-day-exploited-by-armory-castle-930fe121e4fa) · **CVE:** CVE-2026-123890 |
| MITRE ATT&CK | T1059.004, T1105, T1136 (analyst-mapped) |
| CVE | CVE-2026-123890 |
| Type | IOC-based |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2` |
| Recommended window | 30d, subject to retention |
| Query cost | medium |
| Hit confidence | medium |

## Description

If BEARBONES, BONESAW, LAZYBONES or the VMFS extraction tool ran, process telemetry will show their reported names and arguments or curl -k / base64 staging into /tmp.

## Query

```cql
// HUNT-ID: CTI-20261121-vcenter-02
// TITLE: Find reported tooling and staging commands
// HYPOTHESIS: If BEARBONES, BONESAW, LAZYBONES or the VMFS extraction tool ran, process telemetry will show their reported names and arguments or curl -k / base64 staging into /tmp.
// ATT&CK: T1059.004, T1105, T1136
// SOURCE: https://medium.com/@brent.hachey/a-threat-hunt-report-for-the-vmware-vcenter-zero-day-exploited-by-armory-castle-930fe121e4fa
// AUTHOR    : krlplm
// Scope and filter relevant telemetry, then present investigation pivots.
#event_simpleName=ProcessRollup2 event_platform=Lin
// Reported binaries and command fragments; shell staging is behavioral.
| case {
    FileName=/^dbr$/i CommandLine=/-R/ CommandLine=/-p\s+(53|33992)(\s|$)/ | signal := "BEARBONES";
    FileName=/^vcenter-db-teamcheck-go$/i CommandLine=/(^|\s)csa(\s|$)/i | signal := "BONESAW";
    FileName=/^(vmtoolscs|vmfs_browser\.py)$/i OR CommandLine=/(^|\/)vmfs_browser\.py(\s|$)/i | signal := "reported tool";
    FileName=/^curl$/i CommandLine=/(^|\s)-k(\s|$)/ CommandLine=/\/tmp\//i | signal := "curl temp staging";
    FileName=/^(sh|bash|dash|zsh|ksh)$/i CommandLine=/echo/i CommandLine=/base64/i CommandLine=/\/tmp\//i | signal := "base64 temp staging";
    *;
  }
| signal=*
| table([@timestamp, aid, ComputerName, UserName, FileName, ParentBaseFileName, CommandLine, TargetProcessId, signal], limit=1000)
```

## Tuning / false positives

- Baseline the relevant systems, expected tools and traffic; refine exclusions by verified process and host identity.

## Validation

- Run a short-window telemetry control with filters removed and `fieldset()`; validate syntax and, where safe, a positive test in the tenant.

## Triage / next pivots

- Review the process tree by `aid` and Falcon process ID, associated DNS/network and file activity, and relevant account activity around the event.

## Notes / limitations

- Shell redirection and command-line truncation may obscure staging. csa is associated with SSO admin creation, which requires identity logs to confirm.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
