# Find connections and commands referencing the reported C2

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261208-apereo-cas-01` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-12-08 |
| Report / topic | CrowdStrike — Apereo CAS |
| Source | [LLM-Assisted Campaign Against Apereo CAS Demonstrates Iterative AI Capabilities](https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/) (CrowdStrike, 2026-12-07) · **CVE:** n/a |
| MITRE ATT&CK | T1573.002 Asymmetric Cryptography; T1572 Protocol Tunneling (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2, NetworkConnectIP4` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | high |

## Description

The actor’s TLS shells or SSH tunnel will leave connections to 84.75.40.95 or process command lines containing that address.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261208-apereo-cas-01
// TITLE     : Find connections and commands referencing the reported C2
// HYPOTHESIS: The actor’s TLS shells or SSH tunnel will leave connections to 84.75.40.95 or process command lines containing that address.
// ATT&CK    : T1573.002 Asymmetric Cryptography; T1572 Protocol Tunneling
// SOURCE    : https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/
// AUTHOR    : krlplm
// =====================================================================
// [1] Scope to process and outbound network telemetry.
in(field=#event_simpleName, values=["ProcessRollup2","NetworkConnectIP4"])
| event_platform=Lin
// [2] The source IP was refanged; retain all ports and process references.
| (RemoteAddressIP4="84.75.40.95" OR CommandLine=/84\.75\.40\.95/i)
// [3] Keep process and connection identifiers for pivoting.
| table([@timestamp, aid, ComputerName, UserName, FileName, CommandLine, TargetProcessId, ContextProcessId, RemoteAddressIP4, RemotePort], limit=1000)
```

## Tuning / false positives

- Shared infrastructure and administrative investigation commands can match.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to confirm fields, then validate a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and `TargetProcessId` / `ParentProcessId` for the process tree; inspect network and file events via `ContextProcessId` and logons within ±1 hour.

## Notes / limitations

- Network events may lack ComputerName; enrich by aid. No domain was reported, so DNS-name matching is not applicable.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
