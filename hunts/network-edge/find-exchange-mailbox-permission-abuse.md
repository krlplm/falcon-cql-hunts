# Find Exchange mailbox permission abuse

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261118-unit42-06` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-18 |
| Report / topic | Unit 42 — KUKURAT and PerfectPioneer |
| Source | [QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/) (Unit42, 2026-11) · **CVE:** n/a |
| MITRE ATT&CK | T1098.002 Additional Email Delegate Permissions, T1114.002 Remote Email Collection (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2` |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If an operator grants broad mailbox access, PowerShell process telemetry may contain the reported Exchange command fragments.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261118-unit42-06
// TITLE     : Find Exchange mailbox permission abuse
// HYPOTHESIS: If an operator grants broad mailbox access, PowerShell process telemetry may contain the reported Exchange command fragments.
// ATT&CK    : T1098.002 Additional Email Delegate Permissions, T1114.002 Remote Email Collection
// SOURCE    : https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/
// AUTHOR    : krlplm
// =====================================================================
// Scope Windows PowerShell process starts.
#event_simpleName=ProcessRollup2 event_platform=Win
// Common Exchange management hosts.
| FileName=/^(powershell|pwsh|powershell_ise)\.exe$/i
// Match reported role discovery or FullAccess grant; both are behavior patterns.
| case {
    CommandLine=/ApplicationImpersonation/i | behavior := "application impersonation role";
    CommandLine=/Add-MailboxPermission/i CommandLine=/FullAccess/i | behavior := "FullAccess grant";
    *;
  }
// Keep candidates for analyst review.
| behavior=*
// Show commands including Get-Mailbox -ResultSize Unlimited pipelines when captured.
| table([@timestamp, aid, ComputerName, UserName, FileName, CommandLine, ParentBaseFileName, TargetProcessId, behavior], limit=1000)
```

## Tuning / false positives

- Exchange administrators legitimately inspect roles and grant mailbox permissions; review scope, change ticket and account.

## Validation

- Check syntax in the tenant over a short window; remove the behavior or IOC filter and use `fieldset()` to verify source events and fields. Test representative positive events where authorized.

## Triage / next pivots

- Pivot on `aid` and the process IDs to the parent/child tree, DNS, network, file writes and host logons ±1 hour where applicable; investigate identity or message context for third-party logs.

## Notes / limitations

- Interactive or remote PowerShell may not place individual commands in process command lines; use PowerShell script-block and Exchange admin audit logs for coverage.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
