# Find the three reported XLoader chain hashes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261114-asec-xloader-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-14 |
| Report / topic | ASEC — Purchase-order phishing delivering XLoader |
| Source | [Beware of phishing emails disguised as purchase order confirmation requests (Xloader)](https://asec.ahnlab.com/en/96513/) (publication date not stated) · **CVE:** n/a |
| MITRE ATT&CK | T1204.002 User Execution: Malicious File (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=ProcessRollup2 / ImageHash` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | high |

## Description

If reported XLoader-chain files execute or load, we expect matching MD5 telemetry.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261114-asec-xloader-01
// TITLE     : Find the three reported XLoader chain hashes
// HYPOTHESIS: If reported XLoader-chain files execute or load, we expect matching MD5 telemetry.
// ATT&CK    : T1204.002 User Execution: Malicious File (analyst-mapped)
// SOURCE    : https://asec.ahnlab.com/en/96513/
// AUTHOR    : krlplm
// =====================================================================
// Scope execution and module telemetry that may carry MD5.
#event_simpleName=/^(ProcessRollup2|ImageHash)$/ event_platform=Win
// All three source MD5 values, without guessing which sample belongs to each stage.
| in(field=MD5HashData, values=["5bd3c5f273ba5ae4c4ae745c6943a4f7","8b3542531d98a47524c0f468d0158996","e0d7a34bc9f4590bc073d08b50c854d1"], ignoreCase=true)
// Retain both event-specific process-ID forms.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, ImageFileName, MD5HashData, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Account for authorized malware-analysis hosts; exact hashes otherwise warrant investigation.

## Validation

- Test syntax in Falcon over 1h. Remove the match/behavior stages, retain event/platform scope, and run `fieldset()` to confirm every referenced field and telemetry availability. Verify a known historical positive or an authorized lab reproduction, then review volume and truncation warnings. These checks have not been run here.

## Triage / next pivots

- Resolve process ancestry on aid + TargetProcessId; link ContextProcessId to TargetProcessId on the same aid. Review DNS, connections, file writes and logons ±1h, then confirm user and authorization.

## Notes / limitations

- MD5 is not populated on every event. Document, VBS or data-file hashes may never appear in execution/module telemetry. Supplement with email attachment hashing and file inventory; do not assume all three hashes identify executable payloads.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
