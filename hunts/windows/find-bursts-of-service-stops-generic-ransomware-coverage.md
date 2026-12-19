# Find bursts of service stops — generic ransomware coverage

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261103-storm-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-03 |
| Report / topic | Check Point — Storm Ransomware Is Scaling Fast and Selling an AI Powered Image |
| Source | [Storm Ransomware Is Scaling Fast and Selling an AI Powered Image](https://blog.checkpoint.com/exposure-management/storm-ransomware-is-scaling-fast-and-selling-an-ai-powered-image/) (Check Point, date not stated in source text) · **CVE:** n/a |
| MITRE ATT&CK | T1489 Service Stop, T1562.001 Impair Defenses (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If generic ransomware preparation stopped multiple services, we expect bursts of distinct stop commands from one process lineage.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261103-storm-02
// TITLE     : Find bursts of service stops — generic ransomware coverage
// HYPOTHESIS: If generic ransomware preparation stopped multiple services, we expect bursts of distinct stop commands from one process lineage.
// ATT&CK    : T1489 Service Stop, T1562.001 Impair Defenses
// SOURCE    : https://blog.checkpoint.com/exposure-management/storm-ransomware-is-scaling-fast-and-selling-an-ai-powered-image/
// AUTHOR    : krlplm
// =====================================================================
// Generic behavioral coverage: no Storm-specific services or tools are established
#event_simpleName=ProcessRollup2 event_platform=Win
| in(field=FileName, values=["sc.exe","net.exe","net1.exe","powershell.exe","pwsh.exe"], ignoreCase=true) // Behavioral administrative-tool list
| case { // Identify service-stop attempts, not success
    FileName=/^sc\.exe$/i CommandLine=/\sstop\s+\S+/i | hit := "service-stop";
    FileName=/^net1?\.exe$/i CommandLine=/\sstop\s+\S+/i | hit := "service-stop";
    FileName=/^(powershell|pwsh)\.exe$/i CommandLine=/\bStop-Service\b/i | hit := "service-stop";
    *;
}
| hit=* // Keep stop attempts
| win := @timestamp - (@timestamp % 600000) // Ten-minute burst window
| groupBy([aid, ParentProcessId, win], function=[count(CommandLine, distinct=true, as=distinctStops), collect([ComputerName, UserName, FileName, CommandLine], limit=20, separator=" | ")], limit=max) // Retain evidence without splitting on missing names
| distinctStops >= 5 // Starting threshold counts distinct commands, not confirmed services
| table([win, aid, ComputerName, UserName, ParentProcessId, distinctStops, FileName, CommandLine], limit=1000) // Present bounded burst evidence
```

## Tuning / false positives

- Patch/reboot orchestration can stop many services; tune the five-command threshold and baseline approved management parents.

## Validation

- Offline review only; Falcon execution and positive tests remain pending. Run the event/platform scope alone over 1h and append `| fieldset()` to confirm referenced fields and telemetry. Restore filters, check editor syntax and verify an authorized known-positive event before operational use.

## Triage / next pivots

- Pivot on aid plus TargetProcessId (execution), or ContextProcessId (other events) to ProcessRollup2.TargetProcessId. Inspect parents/children, DNS/network, file writes and logons ±1h. Never use OS PID as a durable join key.

## Notes / limitations

- Generic coverage only, not Storm-specific. T1562.001 applies only if security services were targeted. No stop success is inferred. Parent differences and bucket boundaries split bursts; one command stopping many services is missed.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
