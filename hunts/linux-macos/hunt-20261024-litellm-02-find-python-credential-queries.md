# Find Python credential queries

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261024-litellm-02` |
| Category | Linux & macOS (`hunts/linux-macos/`) |
| Date added | 2026-10-24 |
| Report / topic | Microsoft — LiteLLM |
| Source | [LiteLLM startup-hook compromise](https://www.microsoft.com/en-us/security/blog/2026/10/23/inside-the-litellm-1-107-0-supply-chain-compromise-credential-theft-through-python-startup-hooks/) (2026-10-23) · **CVE:** n/a |
| MITRE ATT&CK | T1059.006 Python; T1005 Data from Local System |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2` |
| Recommended window | 24h–7d |
| Query cost | low |
| Hit confidence | medium |

## Description

If collection runs, Python may spawn a credential query.

## Query

```cql
// HUNT-ID: CTI-20261024-litellm-02
// TITLE: Find Python credential queries
// HYPOTHESIS: If collection runs, Python may spawn a credential query.
// ATT&CK: T1059.006, T1005
// SOURCE: https://www.microsoft.com/en-us/security/blog/2026/10/23/inside-the-litellm-1-107-0-supply-chain-compromise-credential-theft-through-python-startup-hooks/
// AUTHOR    : krlplm
#event_simpleName=ProcessRollup2 event_platform=Lin // Unix scope.
| FileName=/^(python[0-9.]*|platform-python)$/i // Restrict interpreter.
| ParentBaseFileName=/^(python[0-9.]*|platform-python)$/i // Python parent.
| CommandLine=/\s-c\s/i // Inline program.
| CommandLine=/LiteLLM_CredentialsTable/i // Target table.
| CommandLine=/credential_values/i // Target field.
| CommandLine=/query_raw/i // Require database API.
| table([@timestamp, aid, ComputerName, UserName, TargetProcessId, ParentProcessId], limit=500) // Omit secrets.
```

## Tuning / false positives

- Authorized exports may overlap.

## Validation

- Drop narrowing filters; check event controls and `fieldset()` over 1h in Falcon.

## Triage / next pivots

- Review ancestry, DNS and restricted arguments.

## Notes / limitations

- Misses model-table/in-process reads.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
