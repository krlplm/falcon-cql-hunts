# Find changes affecting the shared OWA mitigation

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261209-exchange-owa-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-09 |
| Source | [Ismail Tasdelen: Microsoft Exchange Server CVE-2026–145693](https://ismailtasdelen.medium.com/microsoft-exchange-server-cve-2026-145693-what-the-critical-owa-zero-day-means-and-how-to-mitigate-3c8066723507); [Travis Ray Caverhill: Exchange Has an Actively Exploited Zero-Day](https://medium.com/@saltinehacker/exchange-has-an-actively-exploited-zero-day-and-no-patch-yet-241322b044fd); [Lalatendu Keshari Swain: Microsoft Exchange OWA Zero-Day](https://lalatenduswain.medium.com/microsoft-exchange-owa-zero-day-cve-2026-145693-actively-exploited-check-and-mitigate-0832eb15b009) |
| MITRE ATT&CK | T1562.001 Impair Defenses (analyst-mapped) |
| CVE | CVE-2026-145693 |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

An administrator or adversary may block M2.1.0, disable Exchange mitigation, remove the OWA rewrite rule, stop EEMS, or run EOMT to apply the shared rule.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261209-exchange-owa-01
// TITLE     : Find changes affecting the shared OWA mitigation
// HYPOTHESIS: An administrator or adversary may block M2.1.0, disable Exchange mitigation, remove the OWA rewrite rule, stop EEMS, or run EOMT to apply the shared rule.
// ATT&CK    : T1562.001 Impair Defenses (analyst-mapped)
// SOURCE    : https://ismailtasdelen.medium.com/microsoft-exchange-server-cve-2026-145693-what-the-critical-owa-zero-day-means-and-how-to-mitigate-3c8066723507 ; https://medium.com/@saltinehacker/exchange-has-an-actively-exploited-zero-day-and-no-patch-yet-241322b044fd ; https://lalatenduswain.medium.com/microsoft-exchange-owa-zero-day-cve-2026-145693-actively-exploited-check-and-mitigate-0832eb15b009
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope these generic administrative commands to Exchange server aids in the UI.
#event_simpleName=ProcessRollup2 event_platform=Win
// [2] EOMT execution may apply protection; other changes require intent and effective-state review.
// VERIFY FIELD: the FrontEnd\HttpProxy\owa web.config path † varies by Exchange installation.
| case {
    CommandLine=/Set-ExchangeServer/i CommandLine=/-MitigationsBlocked/i | reason := "server mitigation block list change";
    CommandLine=/(Set-ExchangeServer|Set-OrganizationConfig)/i CommandLine=/-MitigationsEnabled[\s:]{1,5}\$false/i | reason := "mitigations disabled";
    CommandLine=/(appcmd(\.exe)?|Remove-WebConfigurationProperty|Clear-WebConfiguration)/i CommandLine=/(rewrite|web\.config)/i CommandLine=/(owa|FrontEnd\\HttpProxy)/i | reason := "OWA rewrite removal review";
    CommandLine=/(Stop-Service|Set-Service|(^|[\\\/\s"])sc(\.exe)?"?\s+(stop|config))/i CommandLine=/MSExchangeMitigation/i | reason := "mitigation service change";  // VERIFY FIELD: EEMS service name MSExchangeMitigation † not named in the sources
    CommandLine=/EOMT\.ps1/i | reason := "EOMT administration";
    *;
  }
| reason=*
// [3] Preserve the complete command and account for change review.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, TargetProcessId, reason], limit=1000)
```

## Tuning / false positives

- Review approved administration and known software against the user and host baseline.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to verify event fields, then check a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs to the process tree, associated file, DNS and network events, and nearby logons.

## Notes / limitations

- This detects commands, not effective mitigation state or actual rule removal; inspect MitigationsApplied, MitigationsBlocked, service state and live CSP headers. EOMT and legitimate changes are expected.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
