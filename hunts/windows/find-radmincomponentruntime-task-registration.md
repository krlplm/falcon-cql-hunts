# Find RadminComponentRuntime task registration

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261020-malwarebytes-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-20 |
| Report / topic | Malwarebytes — AOMEI Backupper update infrastructure compromise |
| Source | [AOMEI Backupper update servers hijacked to push malware: Check your PC](https://www.malwarebytes.com/blog/news/2026/10/aomei-backupper-update-servers-hijacked-to-push-malware-check-your-pc) (Malwarebytes, October 2026 (URL month; publication day unspecified)) · **CVE:** n/a |
| MITRE ATT&CK | T1053.005 Scheduled Task/Job: Scheduled Task (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ScheduledTaskRegistered` |
| Recommended window | 7d initially; retained April–July history in chunks |
| Query cost | low |
| Hit confidence | high for named artifact; medium for malicious attribution |

## Description

If the reported backdoor established task persistence, we expect registration of RadminComponentRuntime.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261020-malwarebytes-03
// TITLE     : Find RadminComponentRuntime task registration
// HYPOTHESIS: If the reported backdoor established task persistence, we expect registration of RadminComponentRuntime.
// ATT&CK    : T1053.005 Scheduled Task/Job: Scheduled Task (analyst-mapped)
// SOURCE    : https://www.malwarebytes.com/blog/news/2026/10/aomei-backupper-update-servers-hijacked-to-push-malware-check-your-pc
// AUTHOR    : krlplm
// =====================================================================
// [1] Persistence registration remains useful when the downloader has deleted itself.
#event_simpleName=ScheduledTaskRegistered event_platform=Win
// [2] Match the exact source task name with an optional scheduler root-path prefix.
| TaskName=/^\\?RadminComponentRuntime$/i
// [3] Retain task action and remote-registration context for attribution.
| table([@timestamp, aid, ComputerName, TaskName, TaskAuthor, TaskExecCommand, TaskExecArguments, TaskXml, ClientComputerName, RemoteAddressIP4], limit=1000)
```

## Tuning / false positives

- Check author, task action, XML and change records for a legitimate task sharing the name before adding an exclusion.

## Validation

- Remove stage [2], inspect `fieldset()`, and verify TaskName root-prefix representation. Compare a known retained registration or authorized harmless task test; empty controls require a sensor/policy review.

## Triage / next pivots

- Inspect the task executable/arguments, observed hashes and signatures, and process execution around registration on aid. Resolve PR2 users and IDs, then network/file activity and logons ±1h; compare both other AOMEI hunts.

## Notes / limitations

- Historical registration may expire while the task persists; use task inventory or Windows task operational logs to cover that gap. TaskAuthor is not necessarily the executing user; confirm identity through process/logon evidence.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
