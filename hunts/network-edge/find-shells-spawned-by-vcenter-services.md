# Find shells spawned by vCenter services

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261217-vcenter-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-12-17 |
| Source | [Medium, 2026-12](https://medium.com/@mishfahkhan692/69-seconds-no-password-inside-the-vmware-vcenter-flaw-hackers-are-already-exploiting-51f6f66ef17a) · **CVE:** CVE-2026-123903 |
| MITRE ATT&CK | T1190 Exploit Public-Facing Application, T1059 Command and Scripting Interpreter (analyst-mapped) |
| CVE | CVE-2026-123903 |
| Type | behavioral |
| Platform / data source | Platform: Lin / Win · Data sources: `#event_simpleName=ProcessRollup2` |
| Recommended window | 7d |
| Query cost | medium · **Hit confidence:** low |

## Description

If an actor follows vCenter directory access with host command execution, a vCenter service may spawn a shell.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261217-vcenter-01
// TITLE     : Find shells spawned by vCenter services
// HYPOTHESIS: If an actor follows vCenter directory access with host command execution, a vCenter service may spawn a shell.
// ATT&CK    : T1190 Exploit Public-Facing Application, T1059 Command and Scripting Interpreter (analyst-mapped)
// SOURCE    : https://medium.com/@mishfahkhan692/69-seconds-no-password-inside-the-vmware-vcenter-flaw-hackers-are-already-exploiting-51f6f66ef17a
// AUTHOR    : krlplm
// =====================================================================
// Scope and filters
#event_simpleName=ProcessRollup2
// Scope to sensor-covered vCenter servers; this is a post-access pivot.
| in(field="ParentBaseFileName", values=["vpxd","vmware-vpxd","vpxd.exe","vmware-vpxd.exe"], ignoreCase=true)
| in(field="FileName", values=["sh","bash","dash","zsh","ksh","cmd.exe","powershell.exe","pwsh.exe"], ignoreCase=true)
// Preserve event fields for triage and cap returned rows.
| tail(10000)
| EventTime := formattime("%Y-%m-%dT%H:%M:%S.%L", field=@timestamp, timezone="UTC")
| join(query={#data_source_name=cid_name | groupBy([cid], function=selectLast(name), limit=max)}, field=[cid], include=[name], mode=left)
| table([EventTime, name, cid, aid, #event_simpleName, ComputerName, UserName, DomainName, ParentBaseFileName, FileName, ImageFileName, CommandLine, TargetProcessId, ParentProcessId], limit=10000)
```

## Tuning / false positives

Administrative tasks can launch shells. The reported directory operations and account creation do not require a shell; a negative result does not rule them out. Audit vCenter SSO for svcmon / Service Monitor and directory exports.

## Validation

In Falcon, remove the hunt filters while retaining the event and platform scope; confirm telemetry exists and use `fieldset()` to check fields. Test a safe representative event where authorized.

## Triage / next pivots

Pivot on `aid` and the process ID to the process tree, related network/DNS events and relevant application or email logs around the event.

## Notes / limitations

Sensor coverage and field population vary by OS and policy; verify in the Falcon Event Data Dictionary. This query has not been executed in your tenant.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
