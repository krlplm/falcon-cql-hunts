# Investigate remote-support clients spawning shells

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261019-socfortress-unc5221-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-10-19 |
| Report / topic | SOCFortress — Armory Castle (UNC5221) Exploitation of BeyondTrust Remote Support (CVE-2026–102764) |
| Source | [Armory Castle (UNC5221) Exploitation of BeyondTrust Remote Support (CVE-2026–102764)](https://socfortress.medium.com/armory-castle-unc5221-exploitation-of-beyondtrust-remote-support-cve-2026-102764-42aac9912577) (SOCFortress, 2026-10-18 UTC) · **CVE:** CVE-2026-102764 |
| MITRE ATT&CK | T1219 Remote Access Software, T1059.001 PowerShell, T1059.003 Windows Command Shell, T1059.004 Unix Shell (analyst-mapped) |
| CVE | CVE-2026-102764 |
| Type | Behavioral |
| Platform / data source | Platform: Win / Lin · Data sources: `#event_simpleName=ProcessRollup2`; sensor coverage and fields must be confirmed. |
| Recommended window | 24h–7d initially; repeat across retained history from August 29, 2026 |
| Query cost | low |
| Hit confidence | low; context and baseline review required |

## Description

If UNC5221 abused appliance-mediated endpoint access, we expect a deployed remote-support client to spawn shells on managed endpoints.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261019-socfortress-unc5221-01
// TITLE     : Investigate remote-support clients spawning shells
// HYPOTHESIS: If UNC5221 abused appliance-mediated endpoint access, we expect a deployed remote-support client to spawn shells on managed endpoints.
// ATT&CK    : T1219 Remote Access Software, T1059.001 PowerShell, T1059.003 Windows Command Shell, T1059.004 Unix Shell (analyst-mapped)
// SOURCE    : https://socfortress.medium.com/armory-castle-unc5221-exploitation-of-beyondtrust-remote-support-cve-2026-102764-42aac9912577
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope to endpoint process starts, not appliance execution.
#event_simpleName=ProcessRollup2
// [2] Keep managed Windows and Linux endpoints.
| in(field="event_platform", values=["Win","Lin"])
// VERIFY FIELD: ParentBaseFileName in Event Data Dictionary for each OS.
// VERIFY BINARY: bomgar-scc / bomgar-pac† are common BeyondTrust (ex-Bomgar) Jump Client / customer client basenames.
//   They are vendor product names, NOT report IOCs; confirm against your deployed client inventory and add OS variants.
// [3] Children of the BeyondTrust remote-support client on the endpoint.
| ParentBaseFileName=/^bomgar-(scc|pac)(\.exe)?$/i
// [4] Generic behavioral shell list, not report IOCs; dash covers Debian/Ubuntu /bin/sh.
| FileName=/^(cmd\.exe|powershell\.exe|pwsh(\.exe)?|sh|bash|dash|zsh|ksh)$/i
// [5] Show process evidence and Falcon IDs for parent/child pivots.
| table([@timestamp, aid, ComputerName, UserName, event_platform, ParentBaseFileName, FileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- Authorized help-desk sessions commonly launch shells. Compare with support tickets and operator identity. Add any reviewed exclusions after stage [4], using verified parent plus image path; avoid blanket client exclusions.

## Validation

- Confirm the bomgar-scc / bomgar-pac† basenames match your deployed clients. Remove stage [4] to confirm client children exist. Confirm an authorized innocuous shell launch in a test support session has the expected parent.
- Run the tag/platform-only control with `| fieldset()` and verify every referenced field in the Event Data Dictionary. Paste into Falcon over 1h to check syntax, then confirm a positive control and inspect runtime/cap warnings. These tenant checks were not run; this file received offline review only.

## Triage / next pivots

- Retrieve the parent PR2 on the same aid with TargetProcessId equal to the hit’s ParentProcessId; retrieve children with ParentProcessId equal to the hit’s TargetProcessId. Pivot to DNS/network/file events using ContextProcessId equal to each PR2 TargetProcessId, then logons ±1h and appliance session logs.

## Notes / limitations

- The source supplies no endpoint binary names. The † vendor client basenames are not from the report and must be verified against your deployment. Direct-child matching misses intermediate launchers and existing sessions. Linux parent/user fields may differ by sensor. This is endpoint post-exploitation coverage, not direct CVE or Sawfly/Bareclaw detection.
- Missing sensors, field population or policy-dependent telemetry can yield zero hits without excluding compromise. Enrich ComputerName from a verified tenant inventory lookup if absent.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
