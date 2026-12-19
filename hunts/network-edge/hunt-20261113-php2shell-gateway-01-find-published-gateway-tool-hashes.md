# Find published gateway-tool hashes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261113-php2shell-gateway-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-13 |
| Report / topic | Check Point — PHP2Shell gateway attacks |
| Source | [PHP2Shell Exploitation on Check Point Gateway](https://research.checkpoint.com/2026/php2shell-exploitation-on-check-point-gateway/) · **CVE:** CVE-2026-109618, CVE-2026-109619, CVE-2026-123039 |
| MITRE ATT&CK | T1190 Exploit Public-Facing Application, T1505.003 Web Shell, T1485 Data Destruction (analyst-mapped) |
| CVE | CVE-2026-109618, CVE-2026-109619, CVE-2026-123039 |
| Type | IOC-based |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2`, `ImageHash`, file-write events, `FileCreateInfo`† |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | high |

## Description

If published intrusion artifacts appear in hashed sensor events, we expect a SHA-256 from the CPR IOC table.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261113-php2shell-gateway-01
// TITLE     : Find published gateway-tool hashes
// HYPOTHESIS: published intrusion artifacts appear in hashed sensor events, we expect a SHA-256 from the CPR IOC table.
// ATT&CK    : T1190 Exploit Public-Facing Application, T1505.003 Web Shell, T1485 Data Destruction
// SOURCE    : https://research.checkpoint.com/2026/php2shell-exploitation-on-check-point-gateway/
// AUTHOR    : krlplm
// =====================================================================
in(field=#event_simpleName, values=["ProcessRollup2","ImageHash","NewExecutableWritten","NewScriptWritten","PeFileWritten","FileCreateInfo"]) // Cover process, module and file hash surfaces.
| event_platform=Lin // Scope Linux/gateway artifacts.
// VERIFY FIELD: FileCreateInfo† and SHA256HashData availability on each file event in Event Data Dictionary.
| in(field=SHA256HashData, values=["edb3e92eb7bda7413a09edcc4b1ba3cbed4bcdf42808a8abce63b6e4c3fda2b3","4171b521fa6441382aa2fa014a08e18ff9a6e0ab6096c9144072bf46b37a2ec8","d7549671c7189979f0624ec52dad9ea6a707d23146e3585ab8f8c4720eca0c63","3b51080a909023f7d484e2443740b572307ce0054eb9e32d98f0a06bfcd2db90","c7d9477309fac6c638a1128442056a242de086996add8cb49cd6496c36003237","0522937c0c0337be54fe25493539e5f5f8ceb9742c980aaff1cfc9515f3a96f7","ee16e1695711b9d60c62925fcfb2fe1a29c18ae26565bc05410a14e16d2a39d7","fb1a6235eb6bce8c9ec8cd8bb85f17c9c2bde8ecb45b7a243a30ceadf26654da"], ignoreCase=true) // All eight literal hashes from CPR's IOC table.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, TargetProcessId, ContextProcessId, ImageFileName, TargetFileName, SHA256HashData], limit=1000) // Preserve stable analyst columns and bounded output.
```

## Tuning / false positives

- Distinguish live deployment from forensic collections, quarantine and research archives.

## Validation

- Run the event/platform scope alone over 1h with `| fieldset()`; confirm required fields and nonzero telemetry. Restore filters and check Falcon editor syntax, volume and any join truncation warnings. A zero result can reflect missing telemetry. No live tenant execution or positive test was performed locally.

## Triage / next pivots

- Link `aid` + `ContextProcessId` to process `aid` + `TargetProcessId`, or inspect the returned process and its parent via ParentProcessId. Pivot to DNS, network, file writes and logons on that aid ±1h; retain original artifacts for review.

## Notes / limitations

- Includes historical PhiliKit lineage samples philistine and libdssafe.so as well as campaign artifacts. The table spells the wiper destory_v6; prose says destroy_v6. Text/session/note files often have no Falcon hashes. Gaia commonly lacks a Falcon sensor.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
