# Find reported Neural Override files

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261203-neural-override-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-03 |
| Report / topic | Unit 42 — Neural Override: The Evolution of a Python RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems |
| Source | [Neural Override: The Evolution of a Python RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) (Unit 42, published 2 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1204.002, T1105 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2, NewExecutableWritten, PeFileWritten, NewScriptWritten |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | high |

## Description

Neural Override execution or file creation may expose one of Unit 42’s six hashes or five reported filenames.

## Query

```cql
// HUNT-ID: CTI-20261203-neural-override-01
// TITLE: Find reported Neural Override files
// HYPOTHESIS: Neural Override execution or file creation may expose one of Unit 42’s six hashes or five reported filenames.
// ATT&CK: T1204.002, T1105 (analyst-mapped)
// SOURCE: https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
// AUTHOR    : krlplm
// Scope execution and file writes; coverage depends on telemetry policy.
in(field=#event_simpleName, values=["ProcessRollup2","NewExecutableWritten","PeFileWritten","NewScriptWritten"])
| event_platform=Win
// Report IOC hashes and names are independent alternatives.
| case {
    in(field=SHA256HashData, values=["7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e","e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9","cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0","fb9abe6285fc0152b35673b36a5fbf1893bf8592fac7e352357ab4bdeccd67f1","bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d","5138f443dfd519c77adcfc1f86821cd1821a558e3e2c5a09b9cc6aab84639657"], ignoreCase=true) | hit := "hash";
    FileName=/^(neural_override_v3\.py|neural_override_v9\.2\.py|neural_override_v9\.3\.py|neural_override_v9\.py|NeuralOverride\.exe)$/i | hit := "filename";
    *;
  }
// Keep IOC matches and preserve both execution and write context.
| hit=*
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, FileName, ImageFileName, TargetFileName, SHA256HashData, TargetProcessId, ContextProcessId, hit], limit=1000)
```

## Tuning / false positives

Names may be reused; review hash and provenance before exclusion.

## Validation

Remove the IOC case filter to confirm event and hash coverage.

## Triage / next pivots

Inspect the process tree on aid and TargetProcessId; pivot to DNS, network and file events by ContextProcessId, and review host logons ±1h.

## Notes / limitations

Script content and hash availability vary; Python scripts may appear only as command-line arguments.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
