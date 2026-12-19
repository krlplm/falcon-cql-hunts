# Find HTA and MSBuild project execution

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261119-uat12643-05` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-19 |
| Report / topic | Cisco Talos — UAT-12643 |
| Source | [Cisco Talos UAT-12643](https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/) · **CVE:** n/a |
| MITRE ATT&CK | T1218.005, T1127.001 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If a user-writable HTA or XML project is executed by a trusted host, this telemetry may reveal it.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261119-uat12643-05
// TITLE     : Find HTA and MSBuild project execution
// HYPOTHESIS: a user-writable HTA or XML project is executed by a trusted host
// ATT&CK    : T1218.005, T1127.001
// SOURCE    : https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/
// AUTHOR    : krlplm
// =====================================================================
// Scope to the reported execution hosts.
#event_simpleName=ProcessRollup2 event_platform=Win
| in(field=FileName, values=["mshta.exe","msbuild.exe"], ignoreCase=true)
// Generic user-writable path patterns, not report IOCs.
| CommandLine=/\\(Users\\[^\\]+\\(AppData|Downloads|Desktop)|Users\\Public|Windows\\Temp|ProgramData)\\/i
// Differentiate file types and hosts.
| case { FileName=/^mshta\.exe$/i CommandLine=/\.hta(\s|"|$)/i | rule := "hta"; FileName=/^msbuild\.exe$/i CommandLine=/\.xml(\s|"|$)/i | rule := "xml-project"; *; }
| rule=*
// Preserve the full invocation for project inspection.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, TargetProcessId, rule], limit=1000)
```

## Tuning / false positives

- Developer builds and administrative HTAs may be legitimate; review project contents for CodeTaskFactory.

## Validation

- Test a benign HTA and XML project from a user directory.

## Triage / next pivots

- Review the event and host context; pivot on `aid` and Falcon process IDs to process tree, DNS, network and file activity, and logons ±1h when available.

## Notes / limitations

- Command-line matching cannot prove the XML contains inline C#; relative paths can be missed.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
