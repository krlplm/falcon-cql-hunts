# Find reported APT hashes and infrastructure

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261031-asec-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-10-31 |
| Report / topic | ASEC — September 2026 Threat Trend Report on APT Attacks (South Korea) |
| Source | [September 2026 Threat Trend Report on APT Attacks (South Korea)](https://asec.ahnlab.com/en/96295/) (ASEC, September 2026 reporting period) · **CVE:** n/a |
| MITRE ATT&CK | T1105 Ingress Tool Transfer; T1071.001 Web Protocols (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: ProcessRollup2, ImageHash, NewExecutableWritten, PeFileWritten, NewScriptWritten, DnsRequest, NetworkConnectIP4 |
| Recommended window | 30d in short batches |
| Query cost | low |
| Hit confidence | medium |

## Description

If reported artifacts or infrastructure occurred in our estate, hash, DNS or network telemetry should match the published indicators.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261031-asec-01
// TITLE     : Find reported APT hashes and infrastructure
// HYPOTHESIS: If reported artifacts or infrastructure occurred in our estate, hash, DNS or network telemetry should match the published indicators.
// ATT&CK    : T1105 Ingress Tool Transfer; T1071.001 Web Protocols (analyst-mapped)
// SOURCE    : https://asec.ahnlab.com/en/96295/
// AUTHOR    : krlplm
// =====================================================================
// Scope events capable of carrying the published indicator types.
#event_simpleName=/^(ProcessRollup2|ImageHash|NewExecutableWritten|PeFileWritten|NewScriptWritten|DnsRequest|NetworkConnectIP4)$/ event_platform=Win
// Tag source IOCs only; refang hostnames and allow hex casing differences.
// VERIFY FIELD: MD5HashData on NewExecutableWritten/PeFileWritten/NewScriptWritten in Event Data Dictionary (guide lists it on ProcessRollup2/ImageHash only)
| case {
    in(field=MD5HashData, values=["0585a54a7edc2b8d84de952c748b62d8", "05c510fc70d4bdeba2253d563720ff24", "0b079ef7bae438b67fc19a875d93a8e3", "10c5864f075c24b64c69e60e79dd6cc1", "112d6bd5d93a3e7fbdacb77e775e7569"], ignoreCase=true) | ioc := "MD5";
    #event_simpleName=DnsRequest DomainName=/(^|\.)(epaper\.dothome\.co\.kr|link24\.kr|lutkdd\.corpsecs\.com|qykvdz\.corpsecs\.com|miej293-qk2insn-12nnsiw\.xo\.je)\.?$/i | ioc := "DNS hostname";
    #event_simpleName=NetworkConnectIP4 RemoteAddressIP4="103.81.116.10" | ioc := "IPv4";
    *;
  }
// Retain IOC matches rather than unrelated events.
| ioc=*
// Preserve matching values and process linkage.
| table([@timestamp, aid, ComputerName, UserName, #event_simpleName, ioc, FileName, ImageFileName, TargetFileName, DomainName, RemoteAddressIP4, MD5HashData, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Shared hosting and shorteners require process and time context; do not broadly exclude these domains.

## Validation

- Not run against Falcon. Parse over 1h in the console; remove detection filters to confirm scoped events exist, then use `fieldset()` to verify required fields. Confirm a known positive and inspect result/truncation warnings before widening.

## Triage / next pivots

- Pivot on aid plus Falcon process IDs: child ParentProcessId to parent TargetProcessId; event ContextProcessId to PR2 TargetProcessId. Review DNS/network, file writes and logons ±1h. For tasks, resolve the action to PR2 on the same aid. Confirm source-specific evidence in the notes below.

## Notes / limitations

- DNS scope is the five reported hostnames and their subdomains, not all corpsecs.com or xo.je tenants. Hash matches establish artifact presence, not execution. // TELEMETRY: file-write hashes may be absent.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
