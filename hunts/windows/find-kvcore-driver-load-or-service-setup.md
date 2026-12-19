# Find kvcore driver load or service setup

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261119-auditteam-04` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-19 |
| Report / topic | Securelist — AuditTeam OpsAgent |
| Source | [Securelist AuditTeam](https://securelist.com/auditteam-opsagent-forced-audit/122031/) · **CVE:** n/a |
| MITRE ATT&CK | T1543.003, T1068, T1562.001 (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: DriverLoad†, ProcessRollup2, RegGenericValueUpdate |
| Recommended window | 30d |
| Query cost | medium |
| Hit confidence | medium |

## Description

If the reported signed driver is loaded or installed as a service, this telemetry may reveal it.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261119-auditteam-04
// TITLE     : Find kvcore driver load or service setup
// HYPOTHESIS: the reported signed driver is loaded or installed as a service
// ATT&CK    : T1543.003, T1068, T1562.001
// SOURCE    : https://securelist.com/auditteam-opsagent-forced-audit/122031/
// AUTHOR    : krlplm
// =====================================================================
// VERIFY FIELD: DriverLoad event and ImageFileName; verify registry fields in Event Data Dictionary.
// TELEMETRY: driver-load and registry coverage vary by sensor and policy.
in(field=#event_simpleName, values=["DriverLoad","ProcessRollup2","RegGenericValueUpdate"])
| event_platform=Win
// Independently match driver load, service command, or service ImagePath update.
| case { #event_simpleName=DriverLoad ImageFileName=/\\kvcore\.sys$/i | ioc := "driver-load"; #event_simpleName=ProcessRollup2 FileName=/^sc\.exe$/i CommandLine=/\s(create|config)\s/i CommandLine=/kvcore\.sys/i | ioc := "service-command"; #event_simpleName=RegGenericValueUpdate RegObjectName=/\\SYSTEM\\CurrentControlSet\\Services\\/i RegStringValue=/kvcore\.sys/i | ioc := "service-registry"; *; }
| ioc=*
// Retain relevant evidence.
| table([@timestamp, aid, ComputerName, #event_simpleName, ImageFileName, CommandLine, RegObjectName, RegStringValue, ContextProcessId, ioc], limit=1000)
```

## Tuning / false positives

- A signed Jiangmin driver can be legitimate; investigate the loading service and security-product termination.

## Validation

- Verify DriverLoad† fields and test service registry visibility.

## Triage / next pivots

- Review the event and host context; pivot on `aid` and Falcon process IDs to process tree, DNS, network and file activity, and logons ±1h when available.

## Notes / limitations

- DriverLoad† and its ImageFileName† are uncertain; service creation can use APIs without sc.exe.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
