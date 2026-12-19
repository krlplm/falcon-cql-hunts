# Find reported pipes and PsExec service artifact

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261118-unit42-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-18 |
| Report / topic | Unit 42 — KUKURAT and PerfectPioneer |
| Source | [QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/) (Unit42, 2026-11) · **CVE:** n/a |
| MITRE ATT&CK | T1021.002 SMB Windows Admin Shares, T1569.002 Service Execution (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `NamedPipeDetectInfo`, `ProcessRollup2`, `ServiceStarted`† |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | low |

## Description

If the reported components run, a named pipe or PsExecService.exe process or service may be observed.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261118-unit42-04
// TITLE     : Find reported pipes and PsExec service artifact
// HYPOTHESIS: If the reported components run, a named pipe or PsExecService.exe process or service may be observed.
// ATT&CK    : T1021.002 SMB Windows Admin Shares, T1569.002 Service Execution
// SOURCE    : https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/
// AUTHOR    : krlplm
// =====================================================================
// TELEMETRY: ServiceStarted† and pipe events depend on sensor and policy.
// VERIFY FIELD: PipeName† and ServiceDisplayName† in the Event Data Dictionary.
in(field=#event_simpleName, values=["NamedPipeDetectInfo","ProcessRollup2","ServiceStarted"])
// Match both pipe field representations and the reported executable/service name.
| case {
    #event_simpleName=NamedPipeDetectInfo TargetFileName=/(^|\\)(PSEXEC|WINDOW_SEC_WATCHDOG)$/i | artifact := "pipe";
    #event_simpleName=NamedPipeDetectInfo PipeName=/(^|\\)(PSEXEC|WINDOW_SEC_WATCHDOG)$/i | artifact := "pipe";
    #event_simpleName=ProcessRollup2 FileName=/^PsExecService\.exe$/i | artifact := "service executable";
    #event_simpleName=ServiceStarted ImageFileName=/[\\\/]PsExecService\.exe$/i | artifact := "service executable";
    #event_simpleName=ServiceStarted ServiceDisplayName=/^PsExec$/i | artifact := "service name";
    *;
  }
// Discard unrelated events.
| artifact=*
// Show the evidence and process context.
| table([@timestamp, aid, ComputerName, #event_simpleName, artifact, TargetFileName, PipeName, FileName, ImageFileName, ServiceDisplayName, ContextProcessId, TargetProcessId, CommandLine], limit=5000)
```

## Tuning / false positives

- PSEXEC pipe and PsExec service names overlap legitimate Sysinternals or administrative activity; verify binary identity and surrounding activity.

## Validation

- Check syntax in the tenant over a short window; remove the behavior or IOC filter and use `fieldset()` to verify source events and fields. Test representative positive events where authorized.

## Triage / next pivots

- Pivot on `aid` and the process IDs to the parent/child tree, DNS, network, file writes and host logons ±1 hour where applicable; investigate identity or message context for third-party logs.

## Notes / limitations

- ServiceDisplayName† may not equal the service key name; validate schema and use Windows service installation logs for registration confirmation.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
