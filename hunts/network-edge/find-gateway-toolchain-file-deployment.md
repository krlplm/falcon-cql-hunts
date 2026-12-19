# Find gateway toolchain file deployment

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261113-php2shell-gateway-04` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-13 |
| Report / topic | Check Point — PHP2Shell gateway attacks |
| Source | [PHP2Shell Exploitation on Check Point Gateway](https://research.checkpoint.com/2026/php2shell-exploitation-on-check-point-gateway/) · **CVE:** CVE-2026-109618, CVE-2026-109619, CVE-2026-123039 |
| MITRE ATT&CK | T1105 Ingress Tool Transfer, T1485 Data Destruction (analyst-mapped) |
| CVE | CVE-2026-109618, CVE-2026-109619, CVE-2026-123039 |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `NewExecutableWritten`, `NewScriptWritten`, `PeFileWritten`, `FileCreateInfo`† |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If the reported toolchain deploys implants or destructive tooling, we expect writes to its documented library, temporary-tool or note paths.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261113-php2shell-gateway-04
// TITLE     : Find gateway toolchain file deployment
// HYPOTHESIS: the reported toolchain deploys implants or destructive tooling, we expect writes to its documented library, temporary-tool or note paths.
// ATT&CK    : T1105 Ingress Tool Transfer, T1485 Data Destruction
// SOURCE    : https://research.checkpoint.com/2026/php2shell-exploitation-on-check-point-gateway/
// AUTHOR    : krlplm
// =====================================================================
in(field=#event_simpleName, values=["NewExecutableWritten","NewScriptWritten","PeFileWritten","FileCreateInfo"]) // Include generic text-file creation where available.
| event_platform=Lin // Scope gateway/Linux artifact deployment.
// VERIFY FIELD: FileCreateInfo† and TargetFileName coverage in Event Data Dictionary.
| TargetFileName=/(^\/lib\/libcpfwcommon\.so$|^\/(tmp|temp)\/[^\/]*(scanner|wiper)[^\/]*$|^\/tmp\/(gogo|destroy_v6|destory_v6|des wiper|\.up\.tpl)$|(^|\/)DREAM_ANNEXATION\.txt$)/i // Documented library drop, scanner/wiper naming, upload staging and destructive note; destory_v6 is the CPR IOC-table spelling, destroy_v6 the prose spelling.
| table([@timestamp, aid, ComputerName, #event_simpleName, ContextProcessId, TargetFileName, SHA256HashData], limit=1000) // Preserve stable analyst columns and bounded output.
```

## Tuning / false positives

- Temporary scanning utilities may be approved. Prioritize the exact library and note paths, then inspect writer ancestry.

## Validation

- Run the event/platform scope alone over 1h with `| fieldset()`; confirm required fields and nonzero telemetry. Restore filters and check Falcon editor syntax, volume and any join truncation warnings. A zero result can reflect missing telemetry. No live tenant execution or positive test was performed locally.

## Triage / next pivots

- Link `aid` + `ContextProcessId` to process `aid` + `TargetProcessId`, or inspect the returned process and its parent via ParentProcessId. Pivot to DNS, network, file writes and logons on that aid ±1h; retain original artifacts for review.

## Notes / limitations

- One hypothesis covers deployment artifacts; a write proves neither deletion nor injection. Linux shared libraries/text may lack specialized write telemetry. Separately inspect /tmp/.p_sock with socket/forensic tools. Session files under /opt/CPcvpn-R81.20/tmp/ containing upload_progress_pwn require a FILE/LOG CONTENT hunt: // VERIFY FIELD: file-content field† and parser in the gateway-log schema. TargetFileName cannot search contents; no unconfirmed Falcon content field is invented. Gaia commonly lacks a sensor.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
