# Find web server command execution

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261204-uat10147-03` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-04 |
| Report / topic | Cisco Talos — Reconstructing UAT-10147’s observed operational attack chain |
| Source | [Cisco Talos — Reconstructing UAT-10147’s observed operational attack chain](https://blog.talosintelligence.com/countering-ai-with-ai-reconstructing-uat-10147s-observed-operational-attack-chain/) (Cisco Talos, published 3 Dec 2026) · **CVE:** n/a (ArcGIS/IIS web-shell activity; no CVE in source) |
| MITRE ATT&CK | T1505.003 Web Shell; T1059.001 PowerShell; T1059.003 Windows Command Shell (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2; GrandParentBaseFileName† |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If a web shell or vulnerable ArcGIS service executes commands, IIS or ArcGIS workers may spawn a shell or reconnaissance tool directly or through a shell.

## Query

```cql
// HUNT-ID: CTI-20261204-uat10147-03
// TITLE: Find web server command execution
// HYPOTHESIS: If a web shell or vulnerable ArcGIS service executes commands, IIS or ArcGIS workers may spawn a shell or reconnaissance tool directly or through a shell.
// ATT&CK: T1505.003 Web Shell; T1059.001 PowerShell; T1059.003 Windows Command Shell (analyst-mapped)
// SOURCE: https://blog.talosintelligence.com/countering-ai-with-ai-reconstructing-uat-10147s-observed-operational-attack-chain/
// AUTHOR    : krlplm
// VERIFY FIELD: ArcSOC.exe, Java/Tomcat attribution and GrandParentBaseFileName† in Event Data Dictionary.
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(cmd|powershell|pwsh|whoami|net|curl|certutil)\.exe$/i
| case {
    ParentBaseFileName=/^(w3wp|ArcSOC|javaw?|tomcat[0-9]{0,4})\.exe$/i | branch := "direct";
    ParentBaseFileName=/^(cmd|powershell|pwsh)\.exe$/i GrandParentBaseFileName=/^(w3wp|ArcSOC|javaw?|tomcat[0-9]{0,4})\.exe$/i | branch := "via-shell";
    *;
  }
| branch=*
| table([@timestamp, aid, ComputerName, UserName, GrandParentBaseFileName, ParentBaseFileName, FileName, CommandLine, branch], limit=1000)
```

## Tuning / false positives

Baseline application automation and verify Java belongs to ArcGIS or Tomcat.

## Validation

Check event availability and parser mappings with `fieldset()`; remove the most restrictive predicate to confirm baseline telemetry.

## Triage / next pivots

Review matching raw events, actor or process lineage, and related authentication, file and network activity around the hit.

## Notes / limitations

A matching event is a lead, not proof of exploitation; collection, retention, process attribution and parser coverage vary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
