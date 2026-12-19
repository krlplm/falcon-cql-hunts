# Find browser command lines exposing the IE-mode gap

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261208-exchange-owa-03` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-08 |
| Report / topic | MAG212 CYBER and Cynox Security — Exchange OWA |
| Source | [There’s No Patch for This Exchange Zero-Day. Here’s How to Block It Today](https://medium.com/@letvoip_13679/theres-no-patch-for-this-exchange-zero-day-here-s-how-to-block-it-today-e9f8d78703b9) (MAG212 CYBER) and [Microsoft Exchange Server Zero-Day Under Active Attack](https://medium.com/@cybersec_cynoxsecurity/microsoft-exchange-server-zero-day-under-active-attack-hackers-target-outlook-webmail-users-528fb1d1ea51) (Cynox Security) · **CVE:** CVE-2026-145693 |
| MITRE ATT&CK | T1189 Drive-by Compromise; T1059.007 JavaScript (analyst-mapped) |
| CVE | CVE-2026-145693 |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | low |

## Description

A user opening OWA in Internet Explorer or Edge IE mode may leave an OWA path in the browser command line, identifying a session outside the CSP mitigation.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261208-exchange-owa-03
// TITLE     : Find browser command lines exposing the IE-mode gap
// HYPOTHESIS: A user opening OWA in Internet Explorer or Edge IE mode may leave an OWA path in the browser command line, identifying a session outside the CSP mitigation.
// ATT&CK    : T1189 Drive-by Compromise; T1059.007 JavaScript
// SOURCE    : https://medium.com/@letvoip_13679/theres-no-patch-for-this-exchange-zero-day-here-s-how-to-block-it-today-e9f8d78703b9 ; https://medium.com/@cybersec_cynoxsecurity/microsoft-exchange-server-zero-day-under-active-attack-hackers-target-outlook-webmail-users-528fb1d1ea51
// AUTHOR    : krlplm
// =====================================================================
// [1] Search browser starts on Windows endpoints.
#event_simpleName=ProcessRollup2 event_platform=Win
// [2] Generic browser names and OWA path are behavioral indicators.
| FileName=/^(msedge|iexplore)\.exe$/i
// VERIFY FIELD: CommandLine may omit the navigated URL and Edge IE-mode state †; verify tenant telemetry.
| CommandLine=/\/owa\//i
// [3] Preserve evidence for browser policy and history review.
| table([@timestamp, aid, ComputerName, UserName, FileName, CommandLine, ParentBaseFileName, TargetProcessId], limit=1000)
```

## Tuning / false positives

- Normal OWA use is expected; Edge matches do not establish IE mode. Check browser policy and history.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to confirm fields, then validate a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and `TargetProcessId` / `ParentProcessId` for the process tree; inspect network and file events via `ContextProcessId` and logons within ±1 hour.

## Notes / limitations

- Low-fidelity exposure signal only: browser navigation and IE-mode state frequently are not in process command lines; this does not detect script execution.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
