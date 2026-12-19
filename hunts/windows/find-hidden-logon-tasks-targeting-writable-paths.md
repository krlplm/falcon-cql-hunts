# Find hidden logon tasks targeting writable paths

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261202-tclbanker-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-12-02 |
| Report / topic | Flashpoint — TCLBanker |
| Source | [TCLBanker: Inside a Sophisticated Banking Trojan Targeting Brazilian Financial Institutions](https://flashpoint.io/blog/tclbanker-inside-a-sophisticated-banking-trojan/) (Flashpoint) · **CVE:** n/a |
| MITRE ATT&CK | T1053.005 Scheduled Task (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `ScheduledTaskRegistered` and task XML |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | low |

## Description

If TCLBanker uses a hidden task at logon, task registration may expose a hidden logon trigger and an action in a writable location.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261202-tclbanker-03
// TITLE     : Find hidden logon tasks targeting writable paths
// HYPOTHESIS: If TCLBanker uses a hidden task at logon, task registration may expose a hidden logon trigger and an action in a writable location.
// ATT&CK    : T1053.005 Scheduled Task
// SOURCE    : https://flashpoint.io/blog/tclbanker-inside-a-sophisticated-banking-trojan/
// AUTHOR    : krlplm
// =====================================================================
// TELEMETRY: task XML availability varies by sensor and policy.
// VERIFY FIELD: ScheduledTaskRegistered, TaskXml and TaskExecCommand in Event Data Dictionary.
#event_simpleName=ScheduledTaskRegistered event_platform=Win
// Behavioral path indicators, not report IOCs; task actions can use other paths.
| TaskExecCommand=/\\(Users\\[^\\]+\\(AppData|Downloads|Desktop)|Users\\Public|ProgramData|Windows\\Temp)\\/i
// Require both XML attributes, allowing ordinary XML whitespace.
| TaskXml=/<Hidden>\s*true\s*<\/Hidden>/i
| TaskXml=/<LogonTrigger[\s>]/i
// Retain task action and XML for validation.
| table([@timestamp, aid, ComputerName, TaskName, TaskAuthor, TaskExecCommand, TaskExecArguments, TaskXml, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Management software can create hidden logon tasks; allowlist verified action paths and publishers after review.

## Validation

- In Falcon, check syntax over 1h, remove the matching filters to confirm event coverage, and use `fieldset()` to check the fields. Create an authorized benign hidden logon task and check its XML representation.

## Triage / next pivots

- Pivot on `aid` and process IDs to the process tree, related file writes and DNS/network events; review host logons within ±1h and relevant application logs.

## Notes / limitations

- This is a generic behavioral lead, not proof of TCLBanker. Alternate XML formatting, variables, nonstandard paths and missing XML reduce coverage; hidden task does not establish a hidden shell window.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
