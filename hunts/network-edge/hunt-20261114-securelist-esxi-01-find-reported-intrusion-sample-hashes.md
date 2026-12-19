# Find reported intrusion sample hashes

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261114-securelist-esxi-01` |
| Category | Network & edge (`hunts/network-edge/`) |
| Date added | 2026-11-14 |
| Report / topic | Securelist — BlackNevas-related virtualization intrusion |
| Source | [Ransomware at the hypervisor layer: how attackers use ESXi and vCenter features for malicious purposes](https://securelist.com/esxi-ransomware/121959/) (publication date not stated) · **CVE:** n/a |
| MITRE ATT&CK | T1219 Remote Access Software (analyst-mapped); T1486 Data Encrypted for Impact |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win / Mac / Lin · Data sources: `#event_simpleName=ProcessRollup2 / ImageHash` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | high |

## Description

If reported intrusion samples execute or load on monitored hosts, we expect SHA-256 or available SHA-1 matches.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261114-securelist-esxi-01
// TITLE     : Find reported intrusion sample hashes
// HYPOTHESIS: If reported intrusion samples execute or load on monitored hosts, we expect SHA-256 or available SHA-1 matches.
// ATT&CK    : T1219 Remote Access Software (analyst-mapped); T1486 Data Encrypted for Impact
// SOURCE    : https://securelist.com/esxi-ransomware/121959/
// AUTHOR    : krlplm
// =====================================================================
// Sweep execution and module records for reported sample hashes.
#event_simpleName=/^(ProcessRollup2|ImageHash)$/
// VERIFY FIELD: SHA1HashData† in Event Data Dictionary; not a confirmed core Falcon field.
| case {
    in(field=SHA256HashData, values=["15dc419b7fbeb50c50820a7cd27997541deafa4fa710f074bb657f0149574baf","5a9b7a0d3f25757aea957713d7e84cabec87597b3474368328a8fd5ed7a12f78"], ignoreCase=true) | hit := "sha256";
    SHA1HashData=/^28f8da19ddcdf26e426875c7a834b34a79bc1c33$/i | hit := "sha1";
    *;
  }
// Missing SHA-1 cannot create a SHA-1 match; preserve SHA-256 coverage.
| hit=*
// Keep both event-specific process keys and hash evidence.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, ImageFileName, TargetProcessId, ContextProcessId, hit, SHA256HashData, SHA1HashData], limit=1000)
```

## Tuning / false positives

- Account for authorized malware-analysis hosts; exact hash hits otherwise warrant investigation.

## Validation

- Test syntax in Falcon over 1h. Remove the match/behavior stages, retain event/platform scope, and run `fieldset()` to confirm every referenced field and telemetry availability. Verify a known historical positive or an authorized lab reproduction, then review volume and truncation warnings. These checks have not been run here.

## Triage / next pivots

- Resolve process ancestry on aid + TargetProcessId; link ContextProcessId to TargetProcessId on the same aid. Review DNS, connections, file writes and logons ±1h, then confirm user and authorization.

## Notes / limitations

- SHA-1 belongs to svhost.exe / lock.exe; the two SHA-256s identify remote-management agent samples. Source provides no ESXi encryptor or Ligolo-ng hash. If SHA1HashData† is unavailable, retain the SHA-256 branch and search SHA-1 in a file inventory or malware repository that supports it.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
