# Find controller configuration commands in interpreters

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261107-refrigeration-03` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-07 |
| Report / topic | Unit 42 — Turning Up the Heat: Inside the Attacks on Europe’s Refrigeration System |
| Source | [Turning Up the Heat: Inside the Attacks on Europe’s Refrigeration System](https://unit42.paloaltonetworks.com/europes-refrigeration-systems-attacks/) (Unit 42, 2026-11-06) · **CVE:** n/a |
| MITRE ATT&CK | T1059 Command and Scripting Interpreter (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win / Mac / Lin · Data sources: `#event_simpleName=ProcessRollup2`; sensor coverage required. |
| Recommended window | 7d; start at 24h |
| Query cost | low |
| Hit confidence | low |

## Description

If a compromised non-OT host launches controller configuration or firmware scripts, OT-related action keywords may appear in interpreter command lines.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261107-refrigeration-03
// TITLE     : Find controller configuration commands in interpreters
// HYPOTHESIS: If a compromised non-OT host launches controller configuration or firmware scripts, OT-related action keywords may appear in interpreter command lines.
// ATT&CK    : T1059 Command and Scripting Interpreter (analyst-mapped)
// SOURCE    : https://unit42.paloaltonetworks.com/europes-refrigeration-systems-attacks/
// AUTHOR    : krlplm
// =====================================================================
// Generic behavioral keywords and interpreter names below are not report IOCs.
#event_simpleName=ProcessRollup2
// Include dash because /bin/sh can resolve to dash on Debian/Ubuntu.
| FileName=/^(cmd|powershell|pwsh|sh|bash|dash|zsh|ksh|python[0-9.]*)(\.exe)?$/i
// Require generic controller context to reduce unrelated firmware work.
| CommandLine=/(refrigerat|defrost|controller)/i
// A separate filter requires possible configuration or firmware action.
| CommandLine=/(firmware|config|setpoint|upload|update|push)/i
// Retain full process context for human review of the actual action.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- Prioritize hosts outside approved OT jump-host aids. Compare image paths, operator accounts and maintenance tickets; benign scripts and software builds match.

## Validation

- Pending console validation: paste into Advanced Event Search over 1h and check for editor errors. For a telemetry control, keep only the event/platform scope and replace remaining stages with `| fieldset()`; confirm every referenced field. Remove behavioral/IOC and threshold filters to establish baseline volume, then restore them. Compare an existing authorized example where available; do not test against live OT equipment. Check runtime and truncation warnings before expanding the window.

## Triage / next pivots

- Resolve host by aid. Retrieve original events for any aggregated bucket, then pivot ProcessRollup2 on aid + TargetProcessId (ContextProcessId for network hits); inspect the parent through ParentProcessId. Review DNS, network and file writes via aid + ContextProcessId and host logons ±1h. Compare verified controller inventory, management change tickets and controller audit logs.

## Notes / limitations

- Keywords are analyst-derived, not observed attacker commands. Dedicated GUI utilities and opaque scripts evade this hunt. No vendor product, utility or firmware filename is asserted.
- // TELEMETRY: Event collection and field population vary by OS, sensor and policy; zero results can indicate missing telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
