# Find service-account SSH reverse tunnels

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261208-apereo-cas-06` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-12-08 |
| Report / topic | CrowdStrike — Apereo CAS |
| Source | [LLM-Assisted Campaign Against Apereo CAS Demonstrates Iterative AI Capabilities](https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/) (CrowdStrike, 2026-12-07) · **CVE:** n/a |
| MITRE ATT&CK | T1572 Protocol Tunneling (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | low |
| Hit confidence | medium |

## Description

The actor’s tomcat service-account tunneling will execute SSH with reverse forwarding and no remote command, possibly via an HTTP CONNECT proxy.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261208-apereo-cas-06
// TITLE     : Find service-account SSH reverse tunnels
// HYPOTHESIS: The actor’s tomcat service-account tunneling will execute SSH with reverse forwarding and no remote command, possibly via an HTTP CONNECT proxy.
// ATT&CK    : T1572 Protocol Tunneling
// SOURCE    : https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/
// AUTHOR    : krlplm
// =====================================================================
// [1] Limit to SSH processes on Linux.
#event_simpleName=ProcessRollup2 event_platform=Lin FileName=/^ssh$/i
// [2] Behavioral options are not report IOCs; require reverse forwarding and no-command mode.
// Reviewer fix: ssh options are case-sensitive (-n/-r are different flags), so no /i; allow bundled flags such as -NR or -fNR.
| CommandLine=/(^|\s)-[A-Za-z]{0,4}R(\s|\d)/
| CommandLine=/(^|\s)-[A-Za-z]{0,4}N(\s|$)/
// [3] Inspect user, proxy and host-key options in context.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- Legitimate SSH reverse tunnels exist; prioritize service accounts and unexpected StrictHostKeyChecking or ProxyCommand settings.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to confirm fields, then validate a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and `TargetProcessId` / `ParentProcessId` for the process tree; inspect network and file events via `ContextProcessId` and logons within ±1 hour.

## Notes / limitations

- The query does not require a specific account or proxy syntax, and cannot establish that the tunnel succeeded.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
