# Find CAS application analysis and Kerberos tools

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261208-apereo-cas-07` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-12-08 |
| Report / topic | CrowdStrike — Apereo CAS |
| Source | [LLM-Assisted Campaign Against Apereo CAS Demonstrates Iterative AI Capabilities](https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/) (CrowdStrike, 2026-12-07) · **CVE:** n/a |
| MITRE ATT&CK | T1620 Reflective Code Loading; T1552.001 Credentials In Files; T1558.003 Kerberoasting (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

The actor’s credential discovery will launch JShell, WAR inspection, or Kerberos utilities from Java or its shell on a host running CAS.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261208-apereo-cas-07
// TITLE     : Find CAS application analysis and Kerberos tools
// HYPOTHESIS: The actor’s credential discovery will launch JShell, WAR inspection, or Kerberos utilities from Java or its shell on a host running CAS.
// ATT&CK    : T1620 Reflective Code Loading; T1552.001 Credentials In Files; T1558.003 Kerberoasting
// SOURCE    : https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: CAS product identification in Java CommandLine is deployment-dependent †; adjust tokens to local inventory.
defineTable(name="cas_hosts", start=7d,
  query={#event_simpleName=ProcessRollup2 event_platform=Lin FileName=/^java$/i CommandLine=/(^|[\/\s"@])(cas\.war|org\.apereo|cas-server)([\/\s".@-]|$)/i | casHost := "yes"},
  include=[aid, casHost])
// [1] Require Java or a Java-descended shell; tool names are behavioral, not report IOCs.
| #event_simpleName=ProcessRollup2 event_platform=Lin
// VERIFY FIELD: GrandParentBaseFileName † may be absent on Linux.
| (ParentBaseFileName=/^java$/i OR (ParentBaseFileName=/^(sh|bash|dash|ash|busybox)$/i AND GrandParentBaseFileName=/^java$/i))
// [2] Select JShell and Kerberos tools, or archive tools inspecting WAR files.
| (FileName=/^(jshell|kvno|klist|kinit|ktutil)$/i OR (FileName=/^(jar|unzip)$/i AND CommandLine=/\.war([^A-Za-z0-9]|$)/i))
// [3] Restrict generic Java behavior to observed CAS hosts.
| match(table="cas_hosts", field=aid, column=aid, include=[casHost], strict=false)
| casHost="yes"
// [4] Retain evidence for process-tree and identity pivots.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, GrandParentBaseFileName, FileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- Developers and administrators inspect WAR files and run Kerberos tools; baseline the account and parent.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to confirm fields, then validate a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and `TargetProcessId` / `ParentProcessId` for the process tree; inspect network and file events via `ContextProcessId` and logons within ±1 hour.

## Notes / limitations

- Tool execution alone does not establish reflective loading, secret access or Kerberoasting; corroborate with identity and service-ticket logs.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
