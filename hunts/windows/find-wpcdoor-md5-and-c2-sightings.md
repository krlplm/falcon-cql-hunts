# Find Wpcdoor MD5 and C2 sightings

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261112-wpcdoor-01` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-12 |
| Report / topic | ASEC — Analysis of Wpcdoor Attack Cases Spread via Korea-Based DVR Management Software |
| Source | [Analysis of Wpcdoor Attack Cases Spread via Korea-Based DVR Management Software](https://asec.ahnlab.com/en/96477/) (ASEC, 2026-11-06) · **CVE:** n/a |
| MITRE ATT&CK | T1105 Ingress Tool Transfer; T1574.002 DLL Side-Loading (analyst-mapped) |
| CVE | — |
| Type | IOC-based |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=/^(ProcessRollup2\|ImageHash\|NewExecutableWritten\|PeFileWritten\|NetworkConnectIP4)$/`; policy/sensor dependencies noted inline. |
| Recommended window | 30d, in chunks |
| Query cost | low |
| Hit confidence | high for exact malicious hash; medium for other IOCs |

## Description

If Wpcdoor tools or published C2 endpoints appeared, we expect MD5 or destination-IP matches.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261112-wpcdoor-01
// TITLE     : Find Wpcdoor MD5 and C2 sightings
// HYPOTHESIS: If Wpcdoor tools or published C2 endpoints appeared, we expect MD5 or destination-IP matches.
// ATT&CK    : T1105 Ingress Tool Transfer; T1574.002 DLL Side-Loading
// SOURCE    : https://asec.ahnlab.com/en/96477/
// AUTHOR    : krlplm
// =====================================================================
// Scope sensor events before content filters.
// VERIFY FIELD: MD5HashData on file-write events in Event Data Dictionary.
#event_simpleName=/^(ProcessRollup2|ImageHash|NewExecutableWritten|PeFileWritten|NetworkConnectIP4)$/
// Independent report IOC branches; do not require hash and network evidence together.
| case {
    in(field=MD5HashData, values=["0a9cb414b53536ad8fc217fc46a2cf56", "14746a3aa1d1882a53d244b39e6895b3", "2376baa1ba3a918f754db6bbc15cb1d7", "6bafd9065f68ecd5778b8c828bb17134", "7e42d1461339572111a2eedfff42e1c2"], ignoreCase=true) | evidence := "MD5";
    in(field=RemoteAddressIP4, values=["144.172.116.37", "172.86.127.14", "172.86.127.89"]) | evidence := "IPv4";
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

- All five MD5s and three IoC-section IPs included. Do not limit to 8443: that port is tied only to the reported HVNC endpoint. Zero hits may reflect absent collection. Joins can miss starts outside the window and truncate subquery results; memory-only behavior can escape file/module telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
