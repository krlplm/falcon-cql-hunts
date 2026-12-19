# Find reported backdoor copies

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261203-hts-backdoors-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-03 |
| Report / topic | ASEC — What Are the Two Backdoors Hidden in the Stock Trading Program? |
| Source | [What Are the Two Backdoors Hidden in the Stock Trading Program?](https://asec.ahnlab.com/en/96898/) (ASEC, date not specified in source text) · **CVE:** n/a |
| MITRE ATT&CK | T1036.005, T1105 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2, NewExecutableWritten, PeFileWritten |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | high |

## Description

Ratrsdoor and Quicdoor may execute or write their reported WMI-directory and wintemp copies.

## Query

```cql
// HUNT-ID: CTI-20261203-hts-backdoors-01
// TITLE: Find reported backdoor copies
// HYPOTHESIS: Ratrsdoor and Quicdoor may execute or write their reported WMI-directory and wintemp copies.
// ATT&CK: T1036.005, T1105 (analyst-mapped)
// SOURCE: https://asec.ahnlab.com/en/96898/
// AUTHOR    : krlplm
// Scope process execution and executable writes.
in(field=#event_simpleName, values=["ProcessRollup2","NewExecutableWritten","PeFileWritten"])
| event_platform=Win
// The report gives both AppData copies and a Temp wintemp copy.
| case {
    #event_simpleName=ProcessRollup2 ImageFileName=/\\AppData\\Roaming\\Microsoft\\WMI\\(WmiApSrv|FailureDetector)\.exe$/i | hit := "process";
    #event_simpleName=ProcessRollup2 ImageFileName=/\\Temp\\wintemp\\SamsungFlow\.exe$/i | hit := "process";
    #event_simpleName=/^(NewExecutableWritten|PeFileWritten)$/ TargetFileName=/\\AppData\\Roaming\\Microsoft\\WMI\\(WmiApSrv|FailureDetector)\.exe$/i | hit := "write";
    #event_simpleName=/^(NewExecutableWritten|PeFileWritten)$/ TargetFileName=/\\Temp\\wintemp\\SamsungFlow\.exe$/i | hit := "write";
    *;
  }
// Present the source artifact and process IDs.
| hit=*
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, ImageFileName, TargetFileName, SHA256HashData, TargetProcessId, ContextProcessId, hit], limit=1000)
```

## Tuning / false positives

Validate paths and signatures; the genuine WmiApSrv executable normally resides under System32\wbem.

## Validation

Confirm executable write and process events from a benign lab file.

## Triage / next pivots

Inspect the process tree on aid and TargetProcessId; pivot to DNS, network and file events by ContextProcessId, and review host logons ±1h.

## Notes / limitations

Redirected AppData or Temp paths can evade these fixed suffixes.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
