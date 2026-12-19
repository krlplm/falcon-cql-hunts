# Find NIK C2 infrastructure and staged files

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261030-nik-c2-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-30 |
| Report / topic | Cisco Talos — NIK C2: The new AI-enabled command-and-control framework |
| Source | [NIK C2: The new AI-enabled command-and-control framework](https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/) (Cisco Talos, 2026-10-29) · **CVE:** n/a |
| MITRE ATT&CK | T1071.001 Web Protocols; T1218.005 Mshta (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `DnsRequest`, `NetworkConnectIP4`, file-write events, `ProcessRollup2` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If NIK C2 communicated or staged reported artifacts, we expect its stated C2 domain/IP or filenames.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261030-nik-c2-01
// TITLE     : Find NIK C2 infrastructure and staged files
// HYPOTHESIS: If NIK C2 communicated or staged reported artifacts, we expect its stated C2 domain/IP or filenames.
// ATT&CK    : T1071.001 Web Protocols; T1218.005 Mshta (analyst-mapped)
// SOURCE    : https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/
// AUTHOR    : krlplm
// =====================================================================
// Scope confirmed event families that can carry report artifacts.
#event_simpleName=/^(ProcessRollup2|ImageHash|NewExecutableWritten|PeFileWritten|NewScriptWritten|DnsRequest|NetworkConnectIP4|RegGenericValueUpdate|AsepValueUpdate)$/ event_platform=Win
// Tag independent source IOCs without requiring co-occurrence.
| case {
    #event_simpleName=DnsRequest DomainName=/(^|\.)total-sitevv\.lol\.?$/i | ioc := "DNS";
    #event_simpleName=NetworkConnectIP4 RemoteAddressIP4="87.120.196.120" | ioc := "C2 IPv4";
    TargetFileName=/\\(lock_screen\.html|lock_start\.bat|mbr_backup\.bin|bootkit\.bin|browserdata\.zip)$/i | ioc := "staged filename";
    #event_simpleName=ProcessRollup2 FileName=/^mshta\.exe$/i CommandLine=/lock_screen\.html/i | ioc := "lockscreen execution";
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

- No file hash appears in supplied Talos text. AES seed/key, certificate serial and JARM are not file hashes; the linked IOC repository was not accessed. Confirmed write events may not cover HTML/BAT/BIN/ZIP files. Proxy/WAF-only paths: /api/c2/update, /api/c2/result, /api/c2/ws. api.openai.com is legitimate, not a malicious IOC.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
