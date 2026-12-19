# Find changes to OWA mitigation controls

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261208-exchange-owa-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-08 |
| Report / topic | MAG212 CYBER and Cynox Security — Exchange OWA |
| Source | [There’s No Patch for This Exchange Zero-Day. Here’s How to Block It Today](https://medium.com/@letvoip_13679/theres-no-patch-for-this-exchange-zero-day-here-s-how-to-block-it-today-e9f8d78703b9) (MAG212 CYBER) and [Microsoft Exchange Server Zero-Day Under Active Attack](https://medium.com/@cybersec_cynoxsecurity/microsoft-exchange-server-zero-day-under-active-attack-hackers-target-outlook-webmail-users-528fb1d1ea51) (Cynox Security) · **CVE:** CVE-2026-145693 |
| MITRE ATT&CK | T1562.001 Impair Defenses (analyst-mapped) |
| CVE | CVE-2026-145693 |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

An operator disabling or removing the reused OWA CSP mitigation will run Exchange mitigation configuration, IIS rewrite, or mitigation-service commands; EOMT execution may instead apply it.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261208-exchange-owa-01
// TITLE     : Find changes to OWA mitigation controls
// HYPOTHESIS: An operator disabling or removing the reused OWA CSP mitigation will run Exchange mitigation configuration, IIS rewrite, or mitigation-service commands; EOMT execution may instead apply it.
// ATT&CK    : T1562.001 Impair Defenses
// SOURCE    : https://medium.com/@letvoip_13679/theres-no-patch-for-this-exchange-zero-day-here-s-how-to-block-it-today-e9f8d78703b9 ; https://medium.com/@cybersec_cynoxsecurity/microsoft-exchange-server-zero-day-under-active-attack-hackers-target-outlook-webmail-users-528fb1d1ea51
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope to Windows processes; apply the Exchange server aid allowlist in the UI.
#event_simpleName=ProcessRollup2 event_platform=Win
// [2] Behavioral administrative commands, not report IOCs; EOMT execution is context, not proof of tampering.
| case {
    CommandLine=/(Set-OrganizationConfig|Set-ExchangeServer)/i CommandLine=/(MitigationsEnabled[\s:]{1,5}\$false|MitigationsBlocked)/i | reason := "Exchange mitigation configuration";
    CommandLine=/(appcmd(\.exe)?|powershell|pwsh)/i CommandLine=/(rewrite|web\.config)/i CommandLine=/(owa|outbound|FrontEnd\\HttpProxy)/i | reason := "IIS rewrite review";
    CommandLine=/(sc(\.exe)?|Set-Service|Stop-Service)/i CommandLine=/MSExchangeMitigation/i | reason := "mitigation service review";
    CommandLine=/EOMT\.ps1/i | reason := "EOMT administration";
    *;
  }
// [3] Keep tagged activity for review.
| reason=*
// [4] Present the command and actor.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, TargetProcessId, reason], limit=1000)
```

## Tuning / false positives

- EOMT, mitigation configuration and IIS administration are expected during remediation; compare with approved change records.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to confirm fields, then validate a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and `TargetProcessId` / `ParentProcessId` for the process tree; inspect network and file events via `ContextProcessId` and logons within ±1 hour.

## Notes / limitations

- VERIFY FIELD: OWA web.config location † varies by deployment; this searches command-line fragments, not the effective CSP rule or file contents.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
