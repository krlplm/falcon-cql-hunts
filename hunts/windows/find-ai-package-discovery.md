# Find AI package discovery

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261204-softwareok-06` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-04 |
| Report / topic | Microsoft Threat Intelligence — Unpacking the SoftwareOK attack chain |
| Source | [Microsoft Threat Intelligence — Unpacking the SoftwareOK attack chain](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) (Microsoft Threat Intelligence, published 2 Dec 2026) · **CVE:** n/a |
| MITRE ATT&CK | T1518 Software Discovery; T1059.001 PowerShell |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2 |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If the Python RAT inventories AI software as Microsoft observed, a command shell or PowerShell process may search site-packages for the reported package names.

## Query

```cql
// HUNT-ID: CTI-20261204-softwareok-06
// TITLE: Find AI package discovery
// HYPOTHESIS: If the Python RAT inventories AI software as Microsoft observed, a command shell or PowerShell process may search site-packages for the reported package names.
// ATT&CK: T1518 Software Discovery; T1059.001 PowerShell
// SOURCE: https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
// AUTHOR    : krlplm
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(powershell|pwsh|cmd)\.exe$/i
| CommandLine=/site-packages/i
| CommandLine=/(ollama|vllm|langchain|llama_index|mlflow)/i
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, ParentProcessId], limit=1000)
```

## Tuning / false positives

Developer and inventory workflows may produce these searches; a search does not establish data theft.

## Validation

Check event availability and parser mappings with `fieldset()`; remove the most restrictive predicate to confirm baseline telemetry.

## Triage / next pivots

Review matching raw events, actor or process lineage, and related authentication, file and network activity around the hit.

## Notes / limitations

A matching event is a lead, not proof of exploitation; collection, retention, process attribution and parser coverage vary.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
