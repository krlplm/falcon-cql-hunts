# Find Exchange OWA worker spawning interpreters

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261208-exchange-owa-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-08 |
| Report / topic | MAG212 CYBER and Cynox Security — Exchange OWA |
| Source | [There’s No Patch for This Exchange Zero-Day. Here’s How to Block It Today](https://medium.com/@letvoip_13679/theres-no-patch-for-this-exchange-zero-day-here-s-how-to-block-it-today-e9f8d78703b9) (MAG212 CYBER) and [Microsoft Exchange Server Zero-Day Under Active Attack](https://medium.com/@cybersec_cynoxsecurity/microsoft-exchange-server-zero-day-under-active-attack-hackers-target-outlook-webmail-users-528fb1d1ea51) (Cynox Security) · **CVE:** CVE-2026-145693 |
| MITRE ATT&CK | T1059.001 PowerShell; T1059.003 Windows Command Shell (analyst-mapped) |
| CVE | CVE-2026-145693 |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

A server-side follow-on compromise on Exchange could cause an OWA IIS worker to spawn a command interpreter; this is not the reported browser XSS itself.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261208-exchange-owa-02
// TITLE     : Find Exchange OWA worker spawning interpreters
// HYPOTHESIS: A server-side follow-on compromise on Exchange could cause an OWA IIS worker to spawn a command interpreter; this is not the reported browser XSS itself.
// ATT&CK    : T1059.001 PowerShell; T1059.003 Windows Command Shell
// SOURCE    : https://medium.com/@letvoip_13679/theres-no-patch-for-this-exchange-zero-day-here-s-how-to-block-it-today-e9f8d78703b9 ; https://medium.com/@cybersec_cynoxsecurity/microsoft-exchange-server-zero-day-under-active-attack-hackers-target-outlook-webmail-users-528fb1d1ea51
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope to Windows process starts; apply the Exchange server aid allowlist in the UI.
#event_simpleName=ProcessRollup2 event_platform=Win
// [2] Match direct IIS children and commands launched through an intermediate shell.
// VERIFY FIELD: GrandParentBaseFileName † availability varies by sensor.
| (ParentBaseFileName=/^w3wp\.exe$/i OR (ParentBaseFileName=/^(cmd|powershell|pwsh)\.exe$/i AND GrandParentBaseFileName=/^w3wp\.exe$/i))
// [3] These generic interpreters are behavioral, not report IOCs.
| FileName=/^(cmd|powershell|pwsh|wscript|cscript|mshta)\.exe$/i
// [4] Preserve lineage; pivot to the parent worker command line for its application pool.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, GrandParentBaseFileName, FileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- IIS applications and maintenance can spawn processes; verify the parent worker has the MSExchangeOWAAppPool argument.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to confirm fields, then validate a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and `TargetProcessId` / `ParentProcessId` for the process tree; inspect network and file events via `ContextProcessId` and logons within ±1 hour.

## Notes / limitations

- Worker identity is not present on every child; the query is an IIS follow-on sanity check, not evidence that this XSS caused server execution.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
