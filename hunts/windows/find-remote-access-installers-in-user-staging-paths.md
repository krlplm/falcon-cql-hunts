# Find remote-access installers in user staging paths

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261203-adobe-update-rmm-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-03 |
| Report / topic | Cofense — Fake Adobe Update Emails Are Handing Threat Actors Remote Control of Victims’ Computers |
| Source | [Fake Adobe Update Emails Are Handing Threat Actors Remote Control of Victims’ Computers](https://cofense.com/blog/fake-adobe-update-emails-are-handing-threat-actors-remote-control-of-victims-computers) (Cofense, date not specified in source text) · **CVE:** n/a |
| MITRE ATT&CK | T1204.002, T1219.002, T1036.005 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

A fake update may cause a user to launch a remote-access tool installer from Downloads, Temp or browser cache.

## Query

```cql
// HUNT-ID: CTI-20261203-adobe-update-rmm-01
// TITLE: Find remote-access installers in user staging paths
// HYPOTHESIS: A fake update may cause a user to launch a remote-access tool installer from Downloads, Temp or browser cache.
// ATT&CK: T1204.002, T1219.002, T1036.005 (analyst-mapped)
// SOURCE: https://cofense.com/blog/fake-adobe-update-emails-are-handing-threat-actors-remote-control-of-victims-computers
// AUTHOR    : krlplm
// Scope Windows process execution.
#event_simpleName=ProcessRollup2 event_platform=Win
// Generic product-name patterns are behavioral indicators, not report IOCs.
// Review fix: allow up to two subfolders (INetCache/Temp use them), add the source's fake-update lure names
// (Adobe/Zoom/Docusign "update" installers that are really RMM tools) and MSI launches via msiexec.
| case {
    ImageFileName=/\\(Downloads|Temp|INetCache)\\([^\\]{1,60}\\){0,2}[^\\]{0,120}(screenconnect|connectwise|goto|datto|fleetdeck|splashtop|itarian)[^\\]{0,120}\.exe$/i | hit := "RMM name in staging path";
    ImageFileName=/\\Downloads\\([^\\]{1,60}\\){0,2}[^\\]{0,60}(adobe|acrobat|reader|zoom|docusign)[^\\]{0,60}(update|updater|install|setup)[^\\]{0,60}\.exe$/i | hit := "update-lure exe in Downloads";
    FileName=/^msiexec\.exe$/i CommandLine=/\\Downloads\\[^"\r\n]{0,160}(screenconnect|connectwise|goto|datto|fleetdeck|splashtop|itarian|adobe|acrobat|reader|zoom|docusign)[^"\\\r\n]{0,120}\.msi/i | hit := "MSI from Downloads";
  }
// Preserve path and launch context for review.
| table([@timestamp, aid, ComputerName, UserName, ImageFileName, FileName, CommandLine, ParentBaseFileName, TargetProcessId, SHA256HashData, hit], limit=1000)
```

## Tuning / false positives

Allowlist sanctioned RMM deployments by aid or host group; verify publisher and download origin.

## Validation

Confirm ProcessRollup2 path collection with a known benign download.

## Triage / next pivots

Inspect the process tree on aid and TargetProcessId; pivot to DNS, network and file events by ContextProcessId, and review host logons ±1h.

## Notes / limitations

Installers renamed to something other than the listed product or lure names are missed; product and lure names are heuristics, not report IOCs. Legitimate Adobe/Zoom updaters run from Program Files, not Downloads, but verify signer on hits.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
