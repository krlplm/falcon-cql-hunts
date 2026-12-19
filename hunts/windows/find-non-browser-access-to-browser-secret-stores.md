# Find non-browser access to browser secret stores

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261105-gorbag-06` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-05 |
| Report / topic | Gorbag: Orcs at the border harvesting intelligence from Ukraine |
| Source | [Gorbag: Orcs at the border harvesting intelligence from Ukraine](https://www.welivesecurity.com/en/eset-research/gorbag-orcs-border-harvesting-intelligence-ukraine/) (ESET, 2026-11-03) · **CVE:** n/a |
| MITRE ATT&CK | T1555.003 Credentials from Web Browsers; T1539 Steal Web Session Cookie |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: FileAccessInfo† read-access telemetry + ProcessRollup2 |
| Recommended window | 7d |
| Query cost | high |
| Hit confidence | medium |

## Description

If BeautyStealer harvests browser secrets, a non-browser process may access credential or cookie databases.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261105-gorbag-06
// TITLE     : Find non-browser access to browser secret stores
// HYPOTHESIS: If BeautyStealer harvests browser secrets, a non-browser process may access credential or cookie databases.
// ATT&CK    : T1555.003 Credentials from Web Browsers; T1539 Steal Web Session Cookie
// SOURCE    : https://www.welivesecurity.com/en/eset-research/gorbag-orcs-border-harvesting-intelligence-ukraine/
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: FileAccessInfo†, TargetFileName on reads†, and ContextProcessId on reads† in Event Data Dictionary.
// TELEMETRY: Conditional read-access candidate; file-write events cannot substitute for reads.
#event_simpleName=FileAccessInfo event_platform=Win
| TargetFileName=/\\(Login Data|Cookies|Local State|cookies\.sqlite|logins\.json|key4\.db)$/i // Generic browser-store basenames, not report file IOCs.
| TargetFileName=/\\(Google\\Chrome|Microsoft\\Edge|Opera Software|Mozilla\\Firefox)\\/i // Restrict to browser profile families in the report.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[FileName, ImageFileName, CommandLine, UserName], mode=inner) // Resolve the reader before excluding browsers.
| FileName=* // Require attribution rather than treating unknown processes as non-browser.
| FileName!=/^(chrome|msedge|opera|firefox)\.exe$/i // Exclude primary browser executables.
| table([@timestamp, aid, ComputerName, UserName, FileName, ImageFileName, CommandLine, TargetFileName, ContextProcessId], limit=1000) // Preserve reader and store evidence.
```

## Tuning / false positives

- Backup, password migration and antivirus readers can match; validate image path and signer in triage before exclusions.

## Validation

- Not tenant-tested. Run the event/platform scope alone over 1h, then `fieldset()` to verify fields; restore filters incrementally. Check editor errors and truncation warnings. Confirm a known positive in an authorized lab or retained telemetry.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs: execution `TargetProcessId`, child `ParentProcessId`, and file/DNS/network `ContextProcessId`. Review the process tree, file writes, network destinations and logons ±1h.

## Notes / limitations

- Conditional hunt requiring verified read telemetry. Standard Falcon telemetry does not guarantee generic file reads. If unavailable, use an EDR file-access source or forensic collection; do not interpret zero as clean. Browser utility processes, alternate Chromium browsers and portable profiles require tuning.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
