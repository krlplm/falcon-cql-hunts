# Find unexpected compute and manager components

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261104-inno-06` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-04 |
| Report / topic | Microsoft — Fake downloads and monetization |
| Source | [Microsoft — Fake-download campaign uses trojanized installers to deliver monetization payloads](https://www.microsoft.com/en-us/security/blog/2026/11/03/fake-download-campaign-uses-trojanized-installers-deliver-monetization-payloads/) · **CVE:** n/a |
| MITRE ATT&CK | T1496 Resource Hijacking; T1036 Masquerading |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: Falcon event types shown in the first query filter; file telemetry depends on sensor/policy. |
| Recommended window | 24h–7d; use 24h for joins |
| Query cost | low |
| Hit confidence | medium; validate with correlated evidence. |

## Description

If monetization software was installed, source component names should execute in known install paths, with silent switches or an Inno parent.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261104-inno-06
// TITLE     : Find unexpected compute and manager components
// HYPOTHESIS: monetization software was installed, source component names should execute in known install paths, with silent switches or an Inno parent.
// ATT&CK    : T1496 Resource Hijacking; T1036 Masquerading
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/11/03/fake-download-campaign-uses-trojanized-installers-deliver-monetization-payloads/
// AUTHOR    : krlplm
// =====================================================================
// Narrow to the article's downstream executable names.
#event_simpleName=ProcessRollup2 event_platform=Win
// Names are report artifacts; no hash IOCs are mixed into this behavior.
| in(field=FileName, values=["boinc.exe","charityengine.exe","ce11.exe","boinctray.exe","AdvancedWindowsManager.exe","Windows Updater.exe"], ignoreCase=true)
// Preserve installation or installed-runtime context for consent review.
| case {
    // The Inno runner is named after the lure (e.g. "Echo Client.tmp") inside %TEMP%\is-*.tmp\, so match the .tmp basename, not "is-".
    ParentBaseFileName=/\.tmp$/i | signal := "Inno parent";
    CommandLine=/\/(qn|S|quiet|norestart)(\s|$)/i | signal := "unattended switch";
    ImageFileName=/\\(Program Files|ProgramData)\\BOINC\\[^\\]+$/i | signal := "BOINC component";
    ImageFileName=/\\AW Manager\\Windows Manager( 1\.0\.0)?\\(AdvancedWindowsManager|Windows Updater)\.exe$/i | signal := "AW Manager component";
    *;
  }
// Keep contextual matches for installer-tree investigation.
| signal=*
// Preserve host identity and pivot fields; missing display fields do not filter rows.
| table([@timestamp, aid, ComputerName, UserName, signal, ParentBaseFileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- BOINC/CharityEngine may be approved. Check software inventory, deployment records and consent.

## Validation

- Not run in Falcon. Retain only event/platform filters as a 1h telemetry control; use `fieldset()` to confirm fields. Restore filters, check editor syntax and known positive examples, then review volume and truncation warnings.

## Triage / next pivots

- Resolve process ancestry on `aid` + `TargetProcessId`/`ParentProcessId`; attribute DNS, network and writes on `aid` + `ContextProcessId`. Review logons ±1h and correlate source-specific web or installation evidence.

## Notes / limitations

- Inno runners can be lure.tmp and eld stages intervene; installed-path branches allow manual indirect ancestor review. Runtime binaries need not themselves receive installer switches. Masquerading applies to deceptive bundle branding, not proof from these names alone.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
