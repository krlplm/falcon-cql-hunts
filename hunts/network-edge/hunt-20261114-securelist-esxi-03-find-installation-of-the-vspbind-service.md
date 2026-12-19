# Find installation of the vspbind service

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261114-securelist-esxi-03` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-14 |
| Report / topic | Securelist — BlackNevas-related virtualization intrusion |
| Source | [Ransomware at the hypervisor layer: how attackers use ESXi and vCenter features for malicious purposes](https://securelist.com/esxi-ransomware/121959/) (publication date not stated) · **CVE:** n/a |
| MITRE ATT&CK | T1543.003 Create or Modify System Process: Windows Service (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=ProcessRollup2 / RegGenericValueUpdate` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If the reported Windows remote-management service is installed, we expect service-key configuration or sc create/config activity naming vspbind.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261114-securelist-esxi-03
// TITLE     : Find installation of the vspbind service
// HYPOTHESIS: If the reported Windows remote-management service is installed, we expect service-key configuration or sc create/config activity naming vspbind.
// ATT&CK    : T1543.003 Create or Modify System Process: Windows Service (analyst-mapped)
// SOURCE    : https://securelist.com/esxi-ransomware/121959/
// AUTHOR    : krlplm
// =====================================================================
// Complement installer commands with service-registry writes.
#event_simpleName=/^(ProcessRollup2|RegGenericValueUpdate)$/ event_platform=Win
// Exact service-name IOC; avoid relying on an uncertain service-start event.
| case {
    #event_simpleName=ProcessRollup2 FileName=/^sc\.exe$/i CommandLine=/\s(create|config)\s+"?vspbind"?(\s|$)/i | hit := "install-command";
    #event_simpleName=RegGenericValueUpdate RegObjectName=/\\SYSTEM\\(CurrentControlSet|ControlSet[0-9]+)\\Services\\vspbind$/i RegValueName=/^(ImagePath|Start|Type)$/i | hit := "service-configuration";
    *;
  }
// Keep only configuration evidence for the reported service.
| hit=*
// Preserve command and registry evidence for binary resolution.
| table([@timestamp, aid, ComputerName, UserName, hit, CommandLine, RegObjectName, RegValueName, RegStringValue, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- A service name can be reused legitimately; verify deployment authorization, path, signer and binary hash.

## Validation

- Test syntax in Falcon over 1h. Remove the match/behavior stages, retain event/platform scope, and run `fieldset()` to confirm every referenced field and telemetry availability. Verify a known historical positive or an authorized lab reproduction, then review volume and truncation warnings. These checks have not been run here.

## Triage / next pivots

- Resolve process ancestry on aid + TargetProcessId; link ContextProcessId to TargetProcessId on the same aid. Review DNS, connections, file writes and logons ±1h, then confirm user and authorization.

## Notes / limitations

- Registry events depend on policy. Numeric Start/Type values may lack RegStringValue. sc config indicates modification, not necessarily first installation; corroborate with Windows System service-install audit logs.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
