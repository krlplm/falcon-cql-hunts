# Find NetamLoader MD5s and C2 DNS

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261030-netamloader-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-30 |
| Report / topic | Kaspersky Securelist — Unknown APT uses NetamLoader to attack a Win10 OS customized for governments in Asia |
| Source | [Unknown APT uses NetamLoader to attack a Win10 OS customized for governments in Asia](https://securelist.com/netamloader/121676/) (Kaspersky Securelist, date not stated in source text) · **CVE:** n/a |
| MITRE ATT&CK | T1574.002 DLL Side-Loading; T1071.001 Web Protocols (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `ProcessRollup2`, `ImageHash`, file-write events, `DnsRequest` |
| Recommended window | 30d |
| Query cost | low |
| Hit confidence | medium |

## Description

If NetamLoader artifacts or communications occurred, we expect reported MD5s or openaigpt4v.com DNS.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261030-netamloader-01
// TITLE     : Find NetamLoader MD5s and C2 DNS
// HYPOTHESIS: If NetamLoader artifacts or communications occurred, we expect reported MD5s or openaigpt4v.com DNS.
// ATT&CK    : T1574.002 DLL Side-Loading; T1071.001 Web Protocols (analyst-mapped)
// SOURCE    : https://securelist.com/netamloader/121676/
// AUTHOR    : krlplm
// =====================================================================
// Scope confirmed event families that can carry report artifacts.
#event_simpleName=/^(ProcessRollup2|ImageHash|NewExecutableWritten|PeFileWritten|NewScriptWritten|DnsRequest|NetworkConnectIP4|RegGenericValueUpdate|AsepValueUpdate)$/ event_platform=Win
// VERIFY FIELD: MD5HashData† on file-write events in Event Data Dictionary; PR2/ImageHash MD5 is confirmed.
// Tag independent source IOCs without requiring co-occurrence.
| case {
    in(field="MD5HashData", values=["f2458ed133f8d0ca19e22c10f577e98e", "e1dc6f1ed193594f2284be22ae08dfa4", "ab81564bcb8ca7e710c66832de747556", "cfb8b281bdf5d9390e64b10c312fb2c1", "67e3617f8709d34f806f8e02badba8a5", "514ac0d73b8a1b73488ef5e2e55a75c3", "514117d536e347560d049cfe0c609632", "9000820d8153c24cd60d53001d3a97b6", "b3c4a635179680edafb5d006cf0cffc6", "4f28622c5e60c01319bf48cf742fe1a5", "c86d53392a87dd3f3e62d62c9b92a9bd"], ignoreCase=true) | ioc := "hash";
    #event_simpleName=DnsRequest DomainName=/(^|\.)openaigpt4v\.com\.?$/i | ioc := "DNS";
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

- The supplied MD5 list is included. Config/resource/XAML and in-memory hashes may never appear in selected telemetry. The 40-character e4537a1762fcafd2fd96bfc825bad34f9db9a24d is an archive filename, not used as a hash. Shared Cloudflare IP omitted. Proxy/WAF-only URL: https://openaigpt4v.com/model_v4/. Malformed openaigpt4vcom rendering is not added as a domain.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
