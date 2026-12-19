# Find new remote-access services

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261203-adobe-update-rmm-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-03 |
| Report / topic | Cofense — Fake Adobe Update Emails Are Handing Threat Actors Remote Control of Victims’ Computers |
| Source | [Fake Adobe Update Emails Are Handing Threat Actors Remote Control of Victims’ Computers](https://cofense.com/blog/fake-adobe-update-emails-are-handing-threat-actors-remote-control-of-victims-computers) (Cofense, date not specified in source text) · **CVE:** n/a |
| MITRE ATT&CK | T1219.002, T1543.003 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

A fake update can install a legitimate RMM tool as a new service, leaving a service-creation command containing a product name or a first-seen RMM agent process launched by services.exe on that host.

## Query

```cql
// HUNT-ID: CTI-20261203-adobe-update-rmm-02
// TITLE: Find new remote-access services
// HYPOTHESIS: A fake update can install a legitimate RMM tool as a new service, leaving a service-creation command or a first-seen services.exe-launched RMM agent.
// ATT&CK: T1219.002, T1543.003 (analyst-mapped)
// SOURCE: https://cofense.com/blog/fake-adobe-update-emails-are-handing-threat-actors-remote-control-of-victims-computers
// AUTHOR    : krlplm
// Scope service-management tools.
#event_simpleName=ProcessRollup2 event_platform=Win
// Review fix: MSI/EXE RMM installers register services through Windows Installer, not only sc.exe,
// so also catch RMM agents started by services.exe (the new service running) and report first-seen per host.
// VERIFY FIELD: vendor agent basenames vary by product/version; product-name patterns are behavioral, not IOCs.
| case {
    FileName=/^(sc|powershell|pwsh)\.exe$/i CommandLine=/(\bcreate\b|New-Service)/i CommandLine=/(screenconnect|connectwise|goto|datto|fleetdeck|splashtop|itarian)/i | hit := "service-create command";
    ParentBaseFileName=/^services\.exe$/i FileName=/^(screenconnect|connectwise|goto|g2a|datto|aem|fleetdeck|splashtop|itarian|itsm)[^\\]{0,80}\.exe$/i | hit := "RMM agent started as service";
  }
// First-seen per host and binary: new agents on hosts that never had them stand out.
| groupBy([aid, hit, FileName], function=[min(@timestamp, as=firstSeen), max(@timestamp, as=lastSeen), count(as=execs), collect([ComputerName, ImageFileName, CommandLine], limit=5, separator=" | ")], limit=max)
| formatTime("%Y-%m-%d %H:%M:%S", field=firstSeen, as=firstTime, timezone="UTC")
| sort(firstSeen, order=desc, limit=1000)
| table([aid, ComputerName, hit, FileName, ImageFileName, CommandLine, firstTime, execs], limit=1000)
```

## Tuning / false positives

Allowlist sanctioned RMM by aid or host group and validate the service binary and owner.

## Validation

Compare with an authorized lab service installation and service inventory.

## Triage / next pivots

Inspect the process tree on aid and TargetProcessId; pivot to DNS, network and file events by ContextProcessId, and review host logons ±1h.

## Notes / limitations

Direct service API calls and generic service names may not emit matching commands.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
