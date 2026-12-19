# Find repeated failed remote logons on management hosts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261107-refrigeration-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-07 |
| Report / topic | Unit 42 — Turning Up the Heat: Inside the Attacks on Europe’s Refrigeration System |
| Source | [Turning Up the Heat: Inside the Attacks on Europe’s Refrigeration System](https://unit42.paloaltonetworks.com/europes-refrigeration-systems-attacks/) (Unit 42, 2026-11-06) · **CVE:** n/a |
| MITRE ATT&CK | T1110 Brute Force; T1078 Valid Accounts (investigative context) (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=UserLogonFailed2`; sensor coverage required. |
| Recommended window | 7d; start at 24h |
| Query cost | low |
| Hit confidence | low |

## Description

If guessed or default credentials are tried against sensor-equipped OT management hosts, we expect repeated network or RDP logon failures from one source.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261107-refrigeration-02
// TITLE     : Find repeated failed remote logons on management hosts
// HYPOTHESIS: If guessed or default credentials are tried against sensor-equipped OT management hosts, we expect repeated network or RDP logon failures from one source.
// ATT&CK    : T1110 Brute Force; T1078 Valid Accounts (investigative context) (analyst-mapped)
// SOURCE    : https://unit42.paloaltonetworks.com/europes-refrigeration-systems-attacks/
// AUTHOR    : krlplm
// =====================================================================
// Target-side Windows authentication; scope target aids to verified OT management hosts in the UI.
#event_simpleName=UserLogonFailed2 event_platform=Win
// Filter raw network and RDP codes before any enrichment.
| in(field=LogonType, values=["3","10"])
// Require source identity for source-based aggregation.
| RemoteAddressIP4=*
// Measure repeated attempts within ten minutes.
| win := @timestamp - (@timestamp % 600000)
// Preserve target and account context for later successful-logon comparison.
| groupBy([aid, ComputerName, RemoteAddressIP4, LogonType, win], function=[count(as=failures), count(UserName, distinct=true, as=accounts), collect([UserName, Status, SubStatus], limit=20, separator=" | ")], limit=max)
// Heuristic threshold, not a count reported by Unit 42.
| failures >= 10
// Do not infer success from failed-authentication rows.
| table([aid, ComputerName, RemoteAddressIP4, LogonType, win, failures, accounts, UserName, Status, SubStatus], limit=500)
```

## Tuning / false positives

- Stale service passwords, vulnerability scans and mistyped logins are common. Tune ten failures per ten minutes and compare subsequent UserLogon events.

## Validation

- Pending console validation: paste into Advanced Event Search over 1h and check for editor errors. For a telemetry control, keep only the event/platform scope and replace remaining stages with `| fieldset()`; confirm every referenced field. Remove behavioral/IOC and threshold filters to establish baseline volume, then restore them. Compare an existing authorized example where available; do not test against live OT equipment. Check runtime and truncation warnings before expanding the window.

## Triage / next pivots

- Resolve host by aid. Retrieve original events for any aggregated bucket, then pivot ProcessRollup2 on aid + TargetProcessId (ContextProcessId for network hits); inspect the parent through ParentProcessId. Review DNS, network and file writes via aid + ContextProcessId and host logons ±1h. Compare verified controller inventory, management change tickets and controller audit logs.

## Notes / limitations

- Initial access and default credentials are speculative in the source. T1078 requires successful-use corroboration. Controller web-admin and SSH authentication require their own logs.
- // TELEMETRY: Event collection and field population vary by OS, sensor and policy; zero results can indicate missing telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
