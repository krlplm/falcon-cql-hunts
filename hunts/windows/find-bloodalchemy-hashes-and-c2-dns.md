# Find BLOODALCHEMY hashes and C2 DNS

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261030-vapor-panda-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-30 |
| Report / topic | CrowdStrike — VAPOR PANDA Uses AI-Driven ARTEX to Scale a Global Espionage Campaign |
| Source | [VAPOR PANDA Uses AI-Driven ARTEX to Scale a Global Espionage Campaign](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) (CrowdStrike, 2026-10-29) · **CVE:** n/a |
| MITRE ATT&CK | T1574.001 Hijack Execution Flow: DLL; T1036.005 Masquerading (source-stated); T1071.001 Web Protocols (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2`, `ImageHash`, file-write events, `DnsRequest` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If the reported artifacts were deployed, we expect their hashes or C2 DNS.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261030-vapor-panda-01
// TITLE     : Find BLOODALCHEMY hashes and C2 DNS
// HYPOTHESIS: If the reported artifacts were deployed, we expect their hashes or C2 DNS.
// ATT&CK    : T1574.001 Hijack Execution Flow: DLL; T1036.005 Masquerading (source-stated); T1071.001 Web Protocols (analyst-mapped)
// SOURCE    : https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/
// AUTHOR    : krlplm
// =====================================================================
// Scope confirmed event families that can carry report artifacts.
#event_simpleName=/^(ProcessRollup2|ImageHash|NewExecutableWritten|PeFileWritten|NewScriptWritten|DnsRequest|NetworkConnectIP4|RegGenericValueUpdate|AsepValueUpdate)$/ event_platform=Win
// Tag independent source IOCs without requiring co-occurrence.
| case {
    in(field="SHA256HashData", values=["49fe70419fd19b81ca8d730a6ef7c1ec71b681d60b390761070d42686c7d2068", "3fb5a9fb3e2cb1d6208966bd4e55d10282d19c7250d827efa560463d60a12ee4", "364251838edfcf5ef1107fa692da3c5bd9a540482449f645992830134bf807ab"], ignoreCase=true) | ioc := "hash";
    #event_simpleName=DnsRequest DomainName=/(^|\.)(nginxmysql\.com|sqlserver-sqlite\.com|www\.ddduuuppp\.com)\.?$/i | ioc := "DNS";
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

- All three SHA256s are included. GameHook is legitimate, so its hash needs context. The encrypted .bin payload may lack hash telemetry. Only www.ddduuuppp.com is literally listed; its parent is not added independently. Write-event hashes depend on policy.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
