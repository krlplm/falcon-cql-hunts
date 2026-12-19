# Find captured campaign file hashes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261209-clickfix-opencode-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-09 |
| Source | [ClickFix campaign targets crypto users with AI coding agent](https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/) (Microsoft Threat Intelligence, 2026-12-08) |
| MITRE ATT&CK | T1105 Ingress Tool Transfer; T1176.001 Browser Extensions |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2, NewScriptWritten, NewExecutableWritten, PeFileWritten` |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | high |

## Description

A captured installer, prompt, or extension file will produce one of Microsoft’s five SHA-256 values in Falcon file or process telemetry.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261209-clickfix-opencode-03
// TITLE     : Find captured campaign file hashes
// HYPOTHESIS: A captured installer, prompt, or extension file will produce one of Microsoft’s five SHA-256 values in Falcon file or process telemetry.
// ATT&CK    : T1105 Ingress Tool Transfer; T1176.001 Browser Extensions
// SOURCE    : https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/
// AUTHOR    : krlplm
// =====================================================================
// [1] Select process and file-write events; sample hashes are normalized to lowercase.
// VERIFY FIELD: SHA256HashData on NewScriptWritten, NewExecutableWritten and PeFileWritten † varies by sensor; script and JSON/JS hashes may not be emitted.
// TELEMETRY: File-write event coverage is policy-dependent.
#event_simpleName=/^(ProcessRollup2|NewScriptWritten|NewExecutableWritten|PeFileWritten)$/ event_platform=Win
// [2] Match only the five report hashes.
| in(field=SHA256HashData, values=["138386e8b4363a5fed9e2cb4a0614589241172633439c6f970abccc6b23eccd4", "64cf02d9ee87bf0748fc8f7d9a6d7fb741e5f68c2644186c3bc29719decdc998", "4066a01d6bd9119bc2f99812e2c9d4824d1679103686f5dc25f5bee66deda2ee", "ba8ca9e5dd7a27baeef6eb94a08dd0ba8d8f8a01d945c987f656b53f522acd57", "0d0ec67ee49d35e22089ec55abffb62ed4a86ef2d2941a87af5a315e2a581de7"], ignoreCase=true)
// [3] Present the written file or executable and the originating process ID.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, SHA256HashData, TargetFileName, ImageFileName, FileName, CommandLine, ContextProcessId, TargetProcessId], limit=1000)
```

## Tuning / false positives

- Review approved administration and known software against the user and host baseline.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to verify event fields, then check a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and Falcon process IDs to the process tree, associated file, DNS and network events, and nearby logons.

## Notes / limitations

- ProcessRollup2 hashes the executable, not the script passed to PowerShell; use file inventory or recovered files if the sensor does not hash these artifacts.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
