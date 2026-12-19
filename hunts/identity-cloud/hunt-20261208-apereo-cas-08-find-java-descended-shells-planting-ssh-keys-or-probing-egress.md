# Find Java-descended shells planting SSH keys or probing egress

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261208-apereo-cas-08` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-12-08 |
| Report / topic | CrowdStrike — Apereo CAS |
| Source | [LLM-Assisted Campaign Against Apereo CAS Demonstrates Iterative AI Capabilities](https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/) (CrowdStrike, 2026-12-07) · **CVE:** n/a |
| MITRE ATT&CK | T1098.004 SSH Authorized Keys; T1016 System Network Configuration Discovery; T1552.005 Cloud Instance Metadata API (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

The actor's CAS-spawned shells will append a key to a service account's `.ssh/authorized_keys`, test egress with Bash `/dev/tcp` probes, or query the cloud metadata endpoint, all with a Java parent or grandparent on a CAS host.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261208-apereo-cas-08
// TITLE     : Find Java-descended shells planting SSH keys or probing egress
// HYPOTHESIS: CAS-spawned shells append to authorized_keys, use /dev/tcp probes, or query IMDS (169.254.169.254).
// ATT&CK    : T1098.004 SSH Authorized Keys; T1016 System Network Configuration Discovery; T1552.005 Cloud Instance Metadata API
// SOURCE    : https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: CAS product identification in Java CommandLine is deployment-dependent †; adjust tokens to local inventory.
defineTable(name="cas_hosts", start=7d,
  query={#event_simpleName=ProcessRollup2 event_platform=Lin FileName=/^java$/i CommandLine=/(^|[\/\s"@])(cas\.war|org\.apereo|cas-server)([\/\s".@-]|$)/i | casHost := "yes"},
  include=[aid, casHost])
// [1] Linux process starts with Java as parent or (via a shell) grandparent.
| #event_simpleName=ProcessRollup2 event_platform=Lin
// VERIFY FIELD: GrandParentBaseFileName † may be absent on Linux.
| (ParentBaseFileName=/^java$/i OR GrandParentBaseFileName=/^java$/i)
// [2] Behavioral patterns from the report (not IOCs): authorized_keys writes, /dev/tcp egress tests, IMDS queries.
| CommandLine=/(\.ssh\/authorized_keys|\/dev\/tcp\/|169\.254\.169\.254)/i
// [3] Restrict generic Java lineage to hosts with observed CAS (CQL-GUIDE-FIXES 2026-12-04).
| match(table="cas_hosts", field=aid, column=aid, include=[casHost], strict=true)
// [4] Retain evidence and lineage.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, GrandParentBaseFileName, FileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- Deployment scripts run by the CAS service account rarely touch authorized_keys; cloud-init style metadata reads from a JVM child are unusual but baseline them first.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to confirm fields, then validate a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and `TargetProcessId` / `ParentProcessId` for the process tree; inspect network and file events via `ContextProcessId` and logons within ±1 hour.

## Notes / limitations

- The 169.254.169.254 address is the standard cloud metadata endpoint, not a report IOC. Pure Bash builtins (e.g. `echo > /dev/tcp/...`) appear only inside a parent shell's command line.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
