# Find public-directory execution of the bundled program

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261127-softwareok-06` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-27 |
| Report / topic | ASEC — Software Supply Chain Attack via the Official SoftwareOK Website: Tampering with Q-Dir and DesktopOK Installation Files |
| Source | [Software Supply Chain Attack via the Official SoftwareOK Website: Tampering with Q-Dir and DesktopOK Installation Files](https://asec.ahnlab.com/en/96827/) (ASEC, 2026-11-26) · **CVE:** n/a |
| MITRE ATT&CK | T1204.002 Malicious File (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2, NewExecutableWritten, PeFileWritten |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If the tampered installer ran its embedded legitimate Q-Dir or DesktopOK binary, process or file-write telemetry may show a product-named executable directly under Users\Public.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261127-softwareok-06
// TITLE     : Find public-directory execution of the bundled program
// HYPOTHESIS: If the tampered installer ran its embedded legitimate Q-Dir or DesktopOK binary, process or file-write telemetry may show a product-named executable directly under Users\Public.
// ATT&CK    : T1204.002 Malicious File
// SOURCE    : https://asec.ahnlab.com/en/96827/
// AUTHOR    : krlplm
// =====================================================================
// Scope process starts and executable writes.
in(field=#event_simpleName, values=["ProcessRollup2","NewExecutableWritten","PeFileWritten"])
| event_platform=Win
// TELEMETRY: executable-write events depend on sensor and policy.
// Product-name patterns are behavioral approximations; the source does not specify embedded filenames.
| case {
    #event_simpleName=ProcessRollup2 ImageFileName=/\\Users\\Public\\(Q-Dir|DesktopOK)[^\\]{0,80}\.exe$/i | activity := "public executable run";
    TargetFileName=/\\Users\\Public\\(Q-Dir|DesktopOK)[^\\]{0,80}\.exe$/i | activity := "public executable write";
    *;
  }
// Present provenance for review.
| activity=*
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, activity, ImageFileName, TargetFileName, FileName, CommandLine, ParentBaseFileName, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Legitimate portable programs may run from Public; inspect the parent and RAT artifacts.

## Validation

- Paste into Falcon over 1h and check syntax; remove the identifying filters to confirm event coverage. Inspect execution and write fields on a test host. These queries were not run against a Falcon tenant.

## Triage / next pivots

- Pivot on `aid` and process IDs to the process tree, DNS, connections and file writes; inspect host logons around the event (±1h).

## Notes / limitations

- The article gives a placeholder filename, not actual basenames; this approximation may miss renamed binaries.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
