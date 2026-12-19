# Find web application script writes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261204-uat10147-02` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-04 |
| Report / topic | Cisco Talos — Reconstructing UAT-10147’s observed operational attack chain |
| Source | [Cisco Talos — Reconstructing UAT-10147’s observed operational attack chain](https://blog.talosintelligence.com/countering-ai-with-ai-reconstructing-uat-10147s-observed-operational-attack-chain/) (Cisco Talos, published 3 Dec 2026) · **CVE:** n/a (ArcGIS/IIS web-shell activity; no CVE in source) |
| MITRE ATT&CK | T1190 Exploit Public-Facing Application; T1505.003 Web Shell (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: NewScriptWritten, WebScriptFileWritten†, ProcessRollup2 |
| Recommended window | 7d |
| Query cost | high |
| Hit confidence | low |

## Description

If the reported ArcGIS upload or traversal succeeds, a server process may write an ASPX, JSP or JSPX file under a web or ArcGIS output directory.

## Query

```cql
// HUNT-ID: CTI-20261204-uat10147-02
// TITLE: Find web application script writes
// HYPOTHESIS: If the reported ArcGIS upload or traversal succeeds, a server process may write an ASPX, JSP or JSPX file under a web or ArcGIS output directory.
// ATT&CK: T1190 Exploit Public-Facing Application; T1505.003 Web Shell (analyst-mapped)
// SOURCE: https://blog.talosintelligence.com/countering-ai-with-ai-reconstructing-uat-10147s-observed-operational-attack-chain/
// AUTHOR    : krlplm
// VERIFY FIELD: NewScriptWritten† coverage, TargetFileName and ContextProcessId on this sensor.
// Review fix: also WebScriptFileWritten† (web-script writes) where available.
in(field=#event_simpleName, values=["NewScriptWritten","WebScriptFileWritten"])
// Candidate destinations are behavioral paths from the report, not indicators of compromise.
| TargetFileName=/[\\\/](wwwroot|webapps|arcgisoutput|arcgisjobs|arcgiscache|arcgissystem|arcgisuploads)[\\\/].{0,500}\.(aspx|jsp|jspx)$/i
// Attribute the write to a web application process; join is capped and may omit results.
// Review fix: join(include=[FileName]) overwrites the written file's FileName, so copy it first.
| writtenFileName := FileName
| join(query={#event_simpleName=ProcessRollup2 | FileName=/^(w3wp|ArcSOC|javaw?|tomcat[0-9]{0,4})(\.exe)?$/i}, start=7d, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[FileName, CommandLine], mode=inner)
| writerProcess := FileName
| table([@timestamp, aid, ComputerName, TargetFileName, writtenFileName, writerProcess, CommandLine, ContextProcessId], limit=1000)
```

## Tuning / false positives

Confirm ArcGIS context for Java processes. Writes can be attributed to another service or missed by file telemetry.

## Validation

Check event availability and parser mappings with `fieldset()`; remove the most restrictive predicate to confirm baseline telemetry.

## Triage / next pivots

Review matching raw events, actor or process lineage, and related authentication, file and network activity around the hit.

## Notes / limitations

A matching event is a lead, not proof of exploitation; collection, retention, process attribution and parser coverage vary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
