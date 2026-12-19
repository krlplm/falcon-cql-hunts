# Find CPconfigdaemon masquerading processes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261113-php2shell-gateway-03` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-13 |
| Report / topic | Check Point — PHP2Shell gateway attacks |
| Source | [PHP2Shell Exploitation on Check Point Gateway](https://research.checkpoint.com/2026/php2shell-exploitation-on-check-point-gateway/) · **CVE:** CVE-2026-109618, CVE-2026-109619, CVE-2026-123039 |
| MITRE ATT&CK | T1036.005 Match Legitimate Resource Name or Location (analyst-mapped) |
| CVE | CVE-2026-109618, CVE-2026-109619, CVE-2026-123039 |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If TSGA launches under its documented disguise, we expect a process basename containing CPconfigdaemon.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261113-php2shell-gateway-03
// TITLE     : Find CPconfigdaemon masquerading processes
// HYPOTHESIS: TSGA launches under its documented disguise, we expect a process basename containing CPconfigdaemon.
// ATT&CK    : T1036.005 Match Legitimate Resource Name or Location
// SOURCE    : https://research.checkpoint.com/2026/php2shell-exploitation-on-check-point-gateway/
// AUTHOR    : krlplm
// =====================================================================
#event_simpleName=ProcessRollup2 event_platform=Lin // Scope Linux execution rather than arbitrary file strings.
| FileName=/^.*CPconfigdaemon.*$/i // Include CPconfigdaemon, slot_CPconfigdaemon and the advisory naming pattern.
| table([@timestamp, aid, ComputerName, UserName, TargetProcessId, ParentProcessId, ParentBaseFileName, FileName, ImageFileName, CommandLine, SHA256HashData], limit=1000) // Preserve stable analyst columns and bounded output.
```

## Tuning / false positives

- Validate package ownership, full path, signer/package metadata where available and hash; legitimate vendor names can match.

## Validation

- Run the event/platform scope alone over 1h with `| fieldset()`; confirm required fields and nonzero telemetry. Restore filters and check Falcon editor syntax, volume and any join truncation warnings. A zero result can reflect missing telemetry. No live tenant execution or positive test was performed locally.

## Triage / next pivots

- Link `aid` + `ContextProcessId` to process `aid` + `TargetProcessId`, or inspect the returned process and its parent via ParentProcessId. Pivot to DNS, network, file writes and logons on that aid ±1h; retain original artifacts for review.

## Notes / limitations

- Pivot to boot persistence and /lib/libcpfwcommon.so. A legitimate-looking name does not prove an implant. Use appliance process listings if Gaia has no Falcon sensor.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
