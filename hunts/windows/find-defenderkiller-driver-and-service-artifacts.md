# Find DefenderKiller driver and service artifacts

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261030-defenderkiller-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-30 |
| Report / topic | Flashpoint — DefenderKiller: How Vulnerable Drivers Are Being Abused to Disable Endpoint Security |
| Source | [DefenderKiller: How Vulnerable Drivers Are Being Abused to Disable Endpoint Security](https://flashpoint.io/blog/defenderkiller-how-vulnerable-drivers-are-being-abused-to-disable-endpoint-security/) (Flashpoint, 2026-10-29) · **CVE:** n/a |
| MITRE ATT&CK | T1562.001 Disable or Modify Tools; T1543.003 Windows Service (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ImageHash`, `ProcessRollup2`, file-write events, registry updates |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If DefenderKiller was prepared, we expect its driver hash/image or service configuration.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261030-defenderkiller-01
// TITLE     : Find DefenderKiller driver and service artifacts
// HYPOTHESIS: If DefenderKiller was prepared, we expect its driver hash/image or service configuration.
// ATT&CK    : T1562.001 Disable or Modify Tools; T1543.003 Windows Service (analyst-mapped)
// SOURCE    : https://flashpoint.io/blog/defenderkiller-how-vulnerable-drivers-are-being-abused-to-disable-endpoint-security/
// AUTHOR    : krlplm
// =====================================================================
// Scope confirmed event families that can carry report artifacts.
#event_simpleName=/^(ProcessRollup2|ImageHash|NewExecutableWritten|PeFileWritten|NewScriptWritten|DnsRequest|NetworkConnectIP4|RegGenericValueUpdate|AsepValueUpdate)$/ event_platform=Win
// Tag independent source IOCs without requiring co-occurrence.
| case {
    in(field="SHA256HashData", values=["d5764d24e78914ab2a9db6b24e323342d0b37998f43add1a9e49b00992b0d645"], ignoreCase=true) | ioc := "hash";
    #event_simpleName=ImageHash ImageFileName=/\\KSLDriver\.sys$/i | ioc := "driver image";
    TargetFileName=/\\KSLDriver\.sys$/i | ioc := "driver write";
    #event_simpleName=ProcessRollup2 FileName=/^sc\.exe$/i CommandLine=/\screate\s/i CommandLine=/(DefenderKiller|KSLDriver\.sys)/i | ioc := "service creation command";
    RegObjectName=/\\SYSTEM\\(CurrentControlSet|ControlSet\d+)\\Services\\DefenderKiller$/i | ioc := "service registry";
    *;
  }
// Keep only IOC matches.
| ioc=*
// Preserve aid where host names may be absent on network/module records.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, ioc, TargetProcessId, ContextProcessId, FileName, ImageFileName, TargetFileName, CommandLine, RegObjectName, RegValueName, RegStringValue, DomainName, RemoteAddressIP4, SHA256HashData, MD5HashData], limit=1000)
```

## Tuning / false positives

- Confirm file provenance, approved deployments and security tests. Names and shared infrastructure can collide with benign activity. Apply exclusions only after validating the process path, signer and parent; narrow the host group and time range before expanding.

## Validation

- Not executed in Falcon. Check syntax over 1h. Remove detection filters/joins, keep each event/platform scope, and run `fieldset()` to verify collection and fields. Confirm a known positive on an authorized lab host; zero rows alone do not establish absence.

## Triage / next pivots

- Build the process tree on aid + TargetProcessId; link ContextProcessId to PR2 TargetProcessId. Inspect parent/children, process DNS/network and file writes, plus host logons ±1h. Preserve raw matching events and inspect the actual artifact.

## Notes / limitations

- The legacy Microsoft driver is legitimate; verify version and authorization. sc.exe is a generic behavioral utility, not a report IOC. Service commands/registry are preparation evidence, not proof of service start. Validate kernel ImageHash coverage. DriverLoad† is omitted.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
