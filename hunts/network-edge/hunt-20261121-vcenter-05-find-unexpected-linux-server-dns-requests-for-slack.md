# Find unexpected Linux server DNS requests for Slack

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261121-vcenter-05` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-21 |
| Report / topic | Brent Hachey — A Threat Hunt Report for the VMware vCenter Zero Day Exploited by ARMORY CASTLE |
| Source | [Brent Hachey — A Threat Hunt Report for the VMware vCenter Zero Day Exploited by ARMORY CASTLE](https://medium.com/@brent.hachey/a-threat-hunt-report-for-the-vmware-vcenter-zero-day-exploited-by-armory-castle-930fe121e4fa) · **CVE:** CVE-2026-123890 |
| MITRE ATT&CK | T1102.002 (analyst-mapped) |
| CVE | CVE-2026-123890 |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `DnsRequest, ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If LAZYBONES-style Slack C2 runs on a Linux server, non-browser processes on that server will resolve Slack domains.

## Query

```cql
// HUNT-ID: CTI-20261121-vcenter-05
// TITLE: Find unexpected Linux server DNS requests for Slack
// HYPOTHESIS: If LAZYBONES-style Slack C2 runs on a Linux server, non-browser processes on that server will resolve Slack domains.
// ATT&CK: T1102.002
// SOURCE: https://medium.com/@brent.hachey/a-threat-hunt-report-for-the-vmware-vcenter-zero-day-exploited-by-armory-castle-930fe121e4fa
// AUTHOR    : krlplm
// Scope and filter relevant telemetry, then present investigation pivots.
defineTable(name="processes", start=7d, query={#event_simpleName=ProcessRollup2 event_platform=Lin}, include=[aid, TargetProcessId, FileName, CommandLine, UserName])
| #event_simpleName=DnsRequest event_platform=Lin
| DomainName=/(^|\.)(slack\.com|slack-edge\.com)\.?$/i
| match(table="processes", field=[aid, ContextProcessId], column=[aid, TargetProcessId], include=[FileName, CommandLine, UserName], strict=true)
// Generic browser and client exclusions are behavioral.
| FileName!=/^(chrome|chromium|chromium-browser|firefox|brave|brave-browser|slack)$/i
| table([@timestamp, aid, ComputerName, UserName, DomainName, FileName, CommandLine, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Baseline the relevant systems, expected tools and traffic; refine exclusions by verified process and host identity.

## Validation

- Run a short-window telemetry control with filters removed and `fieldset()`; validate syntax and, where safe, a positive test in the tenant.

## Triage / next pivots

- Review the process tree by `aid` and Falcon process ID, associated DNS/network and file activity, and relevant account activity around the event.

## Notes / limitations

- slack-edge.com is a behavioral Slack infrastructure pattern; legitimate integrations and resolvers generate noise. Scope to servers near vCenter.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
