# Find interactive TLS reverse-shell commands

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261208-apereo-cas-05` |
| Category | Identity & cloud (`hunts/identity-cloud/`) |
| Date added | 2026-12-08 |
| Report / topic | CrowdStrike — Apereo CAS |
| Source | [LLM-Assisted Campaign Against Apereo CAS Demonstrates Iterative AI Capabilities](https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/) (CrowdStrike, 2026-12-07) · **CVE:** n/a |
| MITRE ATT&CK | T1059.004 Unix Shell; T1573.002 Asymmetric Cryptography (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Lin · Data sources: `ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium |
| Hit confidence | medium |

## Description

The reported BusyBox or OpenSSL reverse shell will expose a TLS client and FIFO or interactive shell syntax in a Linux command line.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261208-apereo-cas-05
// TITLE     : Find interactive TLS reverse-shell commands
// HYPOTHESIS: The reported BusyBox or OpenSSL reverse shell will expose a TLS client and FIFO or interactive shell syntax in a Linux command line.
// ATT&CK    : T1059.004 Unix Shell; T1573.002 Asymmetric Cryptography
// SOURCE    : https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/
// AUTHOR    : krlplm
// =====================================================================
// [1] Search Linux processes; a shell may embed several commands in its command line.
#event_simpleName=ProcessRollup2 event_platform=Lin
// [2] Behavioral patterns, not report IOCs; require both a TLS client and shell/FIFO evidence.
| CommandLine=/(ssl_client|openssl\s+s_client)/i
// Reviewer fix: also accept `mknod ... p` FIFOs and `sh -i` / `ash -i` without the /bin prefix (BusyBox).
| CommandLine=/(mkfifo|mknod\s+\S{1,100}\s+p\b|\b(ba|da|a)?sh\s+-i\b)/i
// [3] Show the responsible process and lineage.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, TargetProcessId, ParentProcessId], limit=1000)
```

## Tuning / false positives

- TLS diagnostics and administration can match; investigate the destination and parent.

## Validation

- Run a short-window event and platform control without the detection filters; use `fieldset()` to confirm fields, then validate a known event or authorized test in Falcon.

## Triage / next pivots

- Pivot on `aid` and `TargetProcessId` / `ParentProcessId` for the process tree; inspect network and file events via `ContextProcessId` and logons within ±1 hour.

## Notes / limitations

- Separate shell processes may split the evidence; embedded ELF activity may not expose a command line.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
