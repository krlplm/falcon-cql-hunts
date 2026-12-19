# Find staged executables and Inno handoffs

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261104-inno-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-04 |
| Report / topic | Microsoft — Fake downloads and monetization |
| Source | [Microsoft — Fake-download campaign uses trojanized installers to deliver monetization payloads](https://www.microsoft.com/en-us/security/blog/2026/11/03/fake-download-campaign-uses-trojanized-installers-deliver-monetization-payloads/) · **CVE:** n/a |
| MITRE ATT&CK | T1204.002 User Execution: Malicious File; T1105 Ingress Tool Transfer |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: Falcon event types shown in the first query filter; file telemetry depends on sensor/policy. |
| Recommended window | 24h–7d; use 24h for joins |
| Query cost | low |
| Hit confidence | medium; validate with correlated evidence. |

## Description

If the Inno delivery chain ran, numbered stages or runner handoff flags should appear in its extraction directory.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261104-inno-03
// TITLE     : Find staged executables and Inno handoffs
// HYPOTHESIS: the Inno delivery chain ran, numbered stages or runner handoff flags should appear in its extraction directory.
// ATT&CK    : T1204.002 User Execution: Malicious File; T1105 Ingress Tool Transfer
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/11/03/fake-download-campaign-uses-trojanized-installers-deliver-monetization-payloads/
// AUTHOR    : krlplm
// =====================================================================
// Scope execution before examining path and arguments.
#event_simpleName=ProcessRollup2 event_platform=Win
// Device-path tail covers the source AppData temporary extraction location.
| ImageFileName=/\\AppData\\Local\\Temp\\is-[^\\]+\.tmp\\[^\\]+$/i
// Tag alternative manifestations of the same installer execution hypothesis.
| case {
    FileName=/^(eld[0-9]+|set_[0-9]+|FirstFast(\[1\])?|SecondRunner(\[1\])?)\.exe$/i | signal := "numbered stage";
    FileName=/\.tmp$/i CommandLine=/\/SL5=/i CommandLine=/\/SPAWNWND=/i CommandLine=/\/FIRSTWND=/i | signal := "runner handoff";
    *;
  }
// Remove unrelated installer events after tagging.
| signal=*
// Preserve host identity and pivot fields; missing display fields do not filter rows.
| table([@timestamp, aid, ComputerName, UserName, signal, ParentBaseFileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- Legitimate Inno installations use these flags; correlate staged names and monetization branches.

## Validation

- Not run in Falcon. Retain only event/platform filters as a 1h telemetry control; use `fieldset()` to confirm fields. Restore filters, check editor syntax and known positive examples, then review volume and truncation warnings.

## Triage / next pivots

- Resolve process ancestry on `aid` + `TargetProcessId`/`ParentProcessId`; attribute DNS, network and writes on `aid` + `ContextProcessId`. Review logons ±1h and correlate source-specific web or installation evidence.

## Notes / limitations

- Runner branch requires all three flags and can miss partial handoffs. Optional [1] follows the vendor hunting pattern.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
