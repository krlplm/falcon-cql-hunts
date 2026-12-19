# Find reported SSH and decryption artifacts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261208-apereo-cas-03` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-12-08 |
| Report / topic | CrowdStrike — Apereo CAS |
| Source | [LLM-Assisted Campaign Against Apereo CAS Demonstrates Iterative AI Capabilities](https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/) (CrowdStrike, 2026-12-07) · **CVE:** n/a |
| MITRE ATT&CK | T1098.004 SSH Authorized Keys; T1572 Protocol Tunneling; T1620 Reflective Code Loading (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | high |

## Description

The actor’s persistence, tunnel setup, or CAS analysis will place blackfyre, KEYON_, the misspelled decryption class, its JAR, or the tunnel key path in a process command line.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261208-apereo-cas-03
// TITLE     : Find reported SSH and decryption artifacts
// HYPOTHESIS: The actor’s persistence, tunnel setup, or CAS analysis will place blackfyre, KEYON_, the misspelled decryption class, its JAR, or the tunnel key path in a process command line.
// ATT&CK    : T1098.004 SSH Authorized Keys; T1572 Protocol Tunneling; T1620 Reflective Code Loading
// SOURCE    : https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/
// AUTHOR    : krlplm
// =====================================================================
// [1] Restrict to Linux process starts.
#event_simpleName=ProcessRollup2 event_platform=Lin
// [2] Match only artifacts written in the report.
| CommandLine=/(blackfyre|KANAL-TEST|KEYON_|S2EncPropertyDecrytingPostProcessor|commons-boot-utils-v22x-2\.2\.x\.RELEASE\.jar|\/home\/tomcat\/\.ssh\/tun)/i
// [3] Preserve the process tree for investigation.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- Security testing or report searches can reproduce these strings.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to confirm fields, then validate a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and `TargetProcessId` / `ParentProcessId` for the process tree; inspect network and file events via `ContextProcessId` and logons within ±1 hour.

## Notes / limitations

- Encoded JShell content may conceal the class name; missing command lines limit coverage.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
