# Find VMware port scanning and nonbaseline connections

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261121-vcenter-04` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-21 |
| Report / topic | Brent Hachey — A Threat Hunt Report for the VMware vCenter Zero Day Exploited by ARMORY CASTLE |
| Source | [Brent Hachey — A Threat Hunt Report for the VMware vCenter Zero Day Exploited by ARMORY CASTLE](https://medium.com/@brent.hachey/a-threat-hunt-report-for-the-vmware-vcenter-zero-day-exploited-by-armory-castle-930fe121e4fa) · **CVE:** CVE-2026-123890 |
| MITRE ATT&CK | T1046, T1190 (analyst-mapped) |
| CVE | CVE-2026-123890 |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2, NetworkConnectIP4` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If an internal host was used to reach vCenter, it will run nmap against VMware ports (2012/5480/9080) or connect to vmdird (2012) or VAMI (5480) outside the management baseline.

## Query

```cql
// HUNT-ID: CTI-20261121-vcenter-04
// TITLE: Find VMware port scanning and nonbaseline connections
// HYPOTHESIS: If an internal host was used to reach vCenter, it will run nmap against VMware ports (2012/5480/9080) or connect to vmdird (2012) or VAMI (5480) outside the management baseline.
// ATT&CK: T1046, T1190
// SOURCE: https://medium.com/@brent.hachey/a-threat-hunt-report-for-the-vmware-vcenter-zero-day-exploited-by-armory-castle-930fe121e4fa
// AUTHOR    : krlplm
// Scope and filter relevant telemetry, then present investigation pivots.
#event_simpleName=/^(ProcessRollup2|NetworkConnectIP4)$/ event_platform=Lin
// Replace aid allowlist after baselining; do not filter network events by ComputerName.
// Review fix: replace the placeholder with baselined management-host aids (aid, not ComputerName, on network events).
| !in(field=aid, values=["<BASELINED_AID_1>", "<BASELINED_AID_2>"])
| case {
    #event_simpleName=ProcessRollup2 FileName=/^nmap$/i CommandLine=/(^|[^0-9])(2012|5480|9080)([^0-9]|$)/ | signal := "VMware port scan command";
    #event_simpleName=NetworkConnectIP4 RemotePort=/^(2012|5480)$/ | signal := "management port connection";
    *;
  }
| signal=*
| table([@timestamp, aid, ComputerName, UserName, FileName, CommandLine, RemoteAddressIP4, RemotePort, ContextProcessId, signal], limit=1000)
```

## Tuning / false positives

- Baseline the relevant systems, expected tools and traffic; refine exclusions by verified process and host identity.

## Validation

- Run a short-window telemetry control with filters removed and `fieldset()`; validate syntax and, where safe, a positive test in the tenant.

## Triage / next pivots

- Review the process tree by `aid` and Falcon process ID, associated DNS/network and file activity, and relevant account activity around the event.

## Notes / limitations

- Restrict destinations to your vCenter inventory and baseline legitimate management hosts; port matches do not establish scanning or exploitation.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
