# Find Citrus tool hashes and infrastructure

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261112-citrus-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-12 |
| Report / topic | Securelist — Citrus Ransomware: VLESS for traffic, Sn00py for encryption, and LLMs lending a hand |
| Source | [Citrus Ransomware: VLESS for traffic, Sn00py for encryption, and LLMs lending a hand](https://securelist.com/citrus-ransomware/121879/) (Securelist, 2026-11-11) · **CVE:** n/a |
| MITRE ATT&CK | T1105 Ingress Tool Transfer; T1572 Protocol Tunneling; T1486 Data Encrypted for Impact (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=/^(ProcessRollup2\|ImageHash\|NewExecutableWritten\|PeFileWritten\|NetworkConnectIP4)$/`; policy/sensor dependencies noted inline. |
| Recommended window | 30d, in chunks |
| Query cost | low |
| Hit confidence | high for exact malicious hash; medium for other IOCs |

## Description

If Citrus used published tools or infrastructure, we expect an MD5 or destination-IP match.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261112-citrus-01
// TITLE     : Find Citrus tool hashes and infrastructure
// HYPOTHESIS: If Citrus used published tools or infrastructure, we expect an MD5 or destination-IP match.
// ATT&CK    : T1105 Ingress Tool Transfer; T1572 Protocol Tunneling; T1486 Data Encrypted for Impact
// SOURCE    : https://securelist.com/citrus-ransomware/121879/
// AUTHOR    : krlplm
// =====================================================================
// Scope sensor events before content filters.
// VERIFY FIELD: MD5HashData on file-write events in Event Data Dictionary.
#event_simpleName=/^(ProcessRollup2|ImageHash|NewExecutableWritten|PeFileWritten|NetworkConnectIP4)$/
// Independent report IOC branches; do not require hash and network evidence together.
| case {
    in(field=MD5HashData, values=["d631627131b90d576d77f4bf530e1abe", "7107fb029e7c63523e3aca5fc8e56b38", "e251df2d0b7c3682965efb4d2009a2f4", "17b29b6c9de80402a45e321bbe1168fa", "9eee984b187423c46c10a63d080da15d", "cf903e4a1629aa0582fd0363b5786676"], ignoreCase=true) | evidence := "MD5";
    in(field=RemoteAddressIP4, values=["91.210.109.118", "91.210.108.180"]) | evidence := "IPv4";
    *;
  }
// Retain only IOC sightings; no port/name restriction can hide renamed tools.
| evidence=*
// Present stable evidence columns; ComputerName may be absent, so retain aid.
| table([@timestamp, aid, ComputerName, #event_simpleName, UserName, evidence, FileName, ImageFileName, TargetFileName, MD5HashData, RemoteAddressIP4, RemotePort, TargetProcessId, ContextProcessId], limit=1000)
```

## Tuning / false positives

- Legitimate administration, testing or evidence collections may overlap; verify process, path, hash and timing before attribution. Add exclusions only after positive filters, using reviewed parent+image path or `aid`; no blanket exclusions supplied.

## Validation

- Not tenant-tested. Run the event/platform scope alone over 1h, append `| fieldset()`, and confirm input fields and collection volume. Restore filters incrementally; check a known retained IOC or safe historical behavior example. Confirm † schemas in the Event Data Dictionary before use. Check join/group truncation and the 1,000-row output cap; narrow or chunk the window if reached.

## Triage / next pivots

- Resolve event `ContextProcessId` to ProcessRollup2 `TargetProcessId` on the same `aid`. Inspect parent/child processes, DNS/network connections and file writes by that process; review host logons ±1h. For process hits, use `TargetProcessId` directly.

## Notes / limitations

- Includes six MD5s: Xray, Meterpreter stager, keylogger, two Sn00py builds and fscan, plus both IoC-section IPs. Dual-use tools and IP reuse require context; a match alone does not prove a tunnel. Zero hits may reflect absent collection. Joins can miss starts outside the window and truncate subquery results; memory-only behavior can escape file/module telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
