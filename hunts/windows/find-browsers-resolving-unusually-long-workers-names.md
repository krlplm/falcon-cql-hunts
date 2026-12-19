# Find browsers resolving unusually long Workers names

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261021-levelblue-wazza-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-21 |
| Report / topic | LevelBlue SpiderLabs — Inside Wazza |
| Source | [Inside Wazza: A Newly Observed Device Code Phishing Kit Targeting Microsoft 365 Accounts](https://www.levelblue.com/blogs/spiderlabs-blog/inside-wazza-a-newly-observed-device-code-phishing-kit-targeting-microsoft-365-accounts) (LevelBlue SpiderLabs, Cris Tomboc and Kevin Adriano, 2026-10-20) · **CVE:** n/a |
| MITRE ATT&CK | T1204.001 Malicious Link (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=DnsRequest`, `#event_simpleName=ProcessRollup2` |
| Recommended window | 24h initially; up to 7d after tuning |
| Query cost | medium |
| Hit confidence | low |

## Description

If a browser follows a Wazza-like redirect chain, we expect DNS to long or segmented workers.dev tenant labels.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261021-levelblue-wazza-02
// TITLE     : Find browsers resolving unusually long Workers names
// HYPOTHESIS: If a browser follows a Wazza-like redirect chain, we expect DNS to long or segmented workers.dev tenant labels.
// ATT&CK    : T1204.001 Malicious Link
// SOURCE    : https://www.levelblue.com/blogs/spiderlabs-blog/inside-wazza-a-newly-observed-device-code-phishing-kit-targeting-microsoft-365-accounts
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope DNS; executable names below are behavioral, not report IOCs.
#event_simpleName=DnsRequest event_platform=Win
// [2] Extract the immediate Workers tenant label, including beneath nested hostnames.
| DomainName=/(^|\.)(?<workerLabel>[^.]+)\.workers\.dev\.?$/i
// [3] Normalize character case before measuring entropy.
| workerLabel := lower(workerLabel)
// [4] Measure tenant label length rather than the shared suffix.
| labelLen := length(workerLabel)
// [5] Retain only separators for a count using confirmed string primitives.
| replace("[^-]", with="", field=workerLabel, as=hyphens)
// [6] Measure segmentation characteristic of service-like names.
| hyphenCount := length(hyphens)
// [7] Calculate a complementary randomness signal.
| entropy := shannonEntropy(workerLabel)
// [8] Keep long names, or long-ish names with segmentation or high entropy (no default branch, so non-matches drop).
| case {
    test(labelLen >= 45)                              | morph := "long";
    test(labelLen >= 24) | test(hyphenCount >= 5)     | morph := "segmented";
    test(labelLen >= 24) | test(entropy >= 3.8)       | morph := "high-entropy";
  }
// [9] Attribute by Falcon process ID and retain browser-originated DNS.
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win FileName=/^(chrome|msedge|firefox|brave|opera)\.exe$/i}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[ComputerName, UserName, FileName, CommandLine], mode=inner)
// [10] Expose measured features for tuning and triage.
| table([@timestamp, aid, ComputerName, UserName, DomainName, ContextProcessId, FileName, CommandLine, workerLabel, labelLen, hyphenCount, entropy, morph], limit=1000)
```

## Tuning / false positives

- Legitimate Workers applications and developer tools can match. Tune 45 characters, or 24 plus five hyphens / entropy 3.8, against your baseline. Add reviewed anchored DomainName exclusions after stage [8].

## Validation

- Remove stage [8] to inspect normal Workers feature distributions. Check joined fields with fieldset(); compare direct and nested source hostnames offline. Console syntax/runtime validation remains required; these queries have not been executed in a tenant.

## Triage / next pivots

- Pivot on aid + ContextProcessId to PR2 TargetProcessId and its parent tree. Review NetworkConnectIP4 from the same process and host logons ±1h. Correlate email, proxy and Entra identity records for the affected user; do not infer authentication success from DNS.

## Notes / limitations

- No report IOC list is used here. Measuring the immediate tenant label can miss short tenants with random nested labels. This morphology heuristic does not establish DGA activity or C2.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
