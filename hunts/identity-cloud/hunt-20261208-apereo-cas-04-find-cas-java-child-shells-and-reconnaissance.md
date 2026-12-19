# Find CAS Java child shells and reconnaissance

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261208-apereo-cas-04` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-12-08 |
| Report / topic | CrowdStrike — Apereo CAS |
| Source | [LLM-Assisted Campaign Against Apereo CAS Demonstrates Iterative AI Capabilities](https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/) (CrowdStrike, 2026-12-07) · **CVE:** n/a |
| MITRE ATT&CK | T1190 Exploit Public-Facing Application; T1059.004 Unix Shell; T1082 System Information Discovery; T1518.001 Security Software Discovery (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

The actor’s CAS exploitation will spawn a shell or reconnaissance utility directly from Java or through a Java-launched shell on a CAS host.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261208-apereo-cas-04
// TITLE     : Find CAS Java child shells and reconnaissance
// HYPOTHESIS: The actor’s CAS exploitation will spawn a shell or reconnaissance utility directly from Java or through a Java-launched shell on a CAS host.
// ATT&CK    : T1190 Exploit Public-Facing Application; T1059.004 Unix Shell; T1082 System Information Discovery; T1518.001 Security Software Discovery
// SOURCE    : https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: CAS product identification in Java CommandLine is deployment-dependent †; adjust tokens to local inventory.
defineTable(name="cas_hosts", start=7d,
  query={#event_simpleName=ProcessRollup2 event_platform=Lin FileName=/^java$/i CommandLine=/(^|[\/\s"@])(cas\.war|org\.apereo|cas-server)([\/\s".@-]|$)/i | casHost := "yes"},
  include=[aid, casHost])
// [1] Behavioral names, not report IOCs; allow a direct Java parent or a shell between Java and the utility.
| #event_simpleName=ProcessRollup2 event_platform=Lin
// VERIFY FIELD: GrandParentBaseFileName † may be absent on Linux.
| (ParentBaseFileName=/^java$/i OR (ParentBaseFileName=/^(sh|bash|dash|ash|busybox)$/i AND GrandParentBaseFileName=/^java$/i))
// [2] Select shells and the reported reconnaissance families.
| FileName=/^(sh|bash|dash|ash|busybox|id|uname|hostname|cat|ps|grep)$/i
// [3] Scope generic Java lineage to hosts with observed CAS; validate the actual Java parent in the process tree.
| match(table="cas_hosts", field=aid, column=aid, include=[casHost], strict=false)
| casHost="yes"
// [4] Retain lineage and commands.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, GrandParentBaseFileName, FileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- CAS startup scripts and health checks can spawn these programs; baseline parent, image and command before excluding.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to confirm fields, then validate a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and `TargetProcessId` / `ParentProcessId` for the process tree; inspect network and file events via `ContextProcessId` and logons within ±1 hour.

## Notes / limitations

- CAS command-line tokens are illustrative product identifiers, not IOCs. Host scoping does not prove the Java parent is CAS; a quiet long-running JVM may be absent from the table.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
