# Find clustered Defender preference tampering

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261203-neural-override-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-03 |
| Report / topic | Unit 42 — Neural Override: The Evolution of a Python RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems |
| Source | [Neural Override: The Evolution of a Python RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) (Unit 42, published 2 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1562.001 (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

Neural Override’s bypass_av routine may spawn PowerShell commands that disable multiple Defender protections in a short interval.

## Query

```cql
// HUNT-ID: CTI-20261203-neural-override-04
// TITLE: Find clustered Defender preference tampering
// HYPOTHESIS: Neural Override’s bypass_av routine may spawn PowerShell commands that disable multiple Defender protections in a short interval.
// ATT&CK: T1562.001 (analyst-mapped)
// SOURCE: https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
// AUTHOR    : krlplm
// Scope PowerShell process starts.
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(powershell|pwsh)\.exe$/i
// Identify one reported Defender preference per event; commands carrying several count once.
| CommandLine=/Set-MpPreference/i
// Accept both "-Flag $true" and "-Flag:$true" forms (review fix).
| CommandLine=/-Disable(RealtimeMonitoring|BehaviorMonitoring|ScriptScanning|IOAVProtection)[\s:]{1,5}(\$true|1|true)\b/i
| CommandLine=/-Disable(?<flag>RealtimeMonitoring|BehaviorMonitoring|ScriptScanning|IOAVProtection)/i
// Mark single commands that already disable two or more protections (review fix: these were dropped before).
| case {
    CommandLine=/-Disable(RealtimeMonitoring|BehaviorMonitoring|ScriptScanning|IOAVProtection)[^\r\n]{1,400}-Disable(RealtimeMonitoring|BehaviorMonitoring|ScriptScanning|IOAVProtection)/i | multi := 1;
    * | multi := 0;
  }
// Group by host, parent and fixed 15-minute interval.
| flag := lower(flag)
| interval := @timestamp - (@timestamp % 900000)
| groupBy([aid, ParentProcessId, interval], function=[count(flag, distinct=true, as=flags), max(multi, as=multiCmd), collect([flag, CommandLine, ComputerName, UserName], limit=20, separator=" | ")], limit=max)
// Keep >=2 distinct flags across commands, or one command carrying several flags.
| case {
    test(flags >= 2) | reason := "distinct flags";
    test(multiCmd >= 1) | reason := "multi-flag command";
  }
| table([aid, ComputerName, UserName, ParentProcessId, interval, flags, multiCmd, reason, flag, CommandLine], limit=1000)
```

## Tuning / false positives

Tune threshold and exclude known management parents only after review.

## Validation

In a lab issue two harmless test commands with the same parent and distinct flags; confirm telemetry without changing production protection.

## Triage / next pivots

Inspect the process tree on aid and TargetProcessId; pivot to DNS, network and file events by ContextProcessId, and review host logons ±1h.

## Notes / limitations

Encoded commands, other switches and windows crossing bucket boundaries are missed. ParentProcessId should resolve to a python/pythonw or PyInstaller process for Neural Override; pivot to it.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
