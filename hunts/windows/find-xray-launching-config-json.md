# Find Xray launching config.json

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261112-citrus-03` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-12 |
| Report / topic | Securelist — Citrus Ransomware: VLESS for traffic, Sn00py for encryption, and LLMs lending a hand |
| Source | [Citrus Ransomware: VLESS for traffic, Sn00py for encryption, and LLMs lending a hand](https://securelist.com/citrus-ransomware/121879/) (Securelist, 2026-11-11) · **CVE:** n/a |
| MITRE ATT&CK | T1572 Protocol Tunneling; T1090.001 Internal Proxy; T1036.005 Match Legitimate Resource Name or Location (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=ProcessRollup2`; policy/sensor dependencies noted inline. |
| Recommended window | 24h initially; widen to 7d |
| Query cost | low |
| Hit confidence | medium for triage; low for campaign attribution |

## Description

If Citrus launched its reverse tunnel, we expect Xray or a reported masquerade referencing config.json.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261112-citrus-03
// TITLE     : Find Xray launching config.json
// HYPOTHESIS: If Citrus launched its reverse tunnel, we expect Xray or a reported masquerade referencing config.json.
// ATT&CK    : T1572 Protocol Tunneling; T1090.001 Internal Proxy; T1036.005 Match Legitimate Resource Name or Location
// SOURCE    : https://securelist.com/citrus-ransomware/121879/
// AUTHOR    : krlplm
// =====================================================================
// Scope sensor events before content filters.
#event_simpleName=ProcessRollup2 event_platform=Win
// Names literally present in source narrative/IoC paths.
| in(field=FileName, values=["xray.exe","mst.exe","sabycenter.exe","webex.exe","rpchost.exe"], ignoreCase=true)
// Require the reported configuration basename, allowing path and quoted arguments.
| CommandLine=/(^|[\\\s"=])config\.json(["\s]|$)/i
// Present stable evidence columns; ComputerName may be absent, so retain aid.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, ImageFileName, CommandLine, TargetProcessId, MD5HashData], limit=1000)
```

## Tuning / false positives

- Legitimate Webex, Xray or administrative configs can match; inspect image path and hash. Add exclusions only after positive filters, using reviewed parent+image path or `aid`; no blanket exclusions supplied.

## Validation

- Not tenant-tested. Run the event/platform scope alone over 1h, append `| fieldset()`, and confirm input fields and collection volume. Restore filters incrementally; check a known retained IOC or safe historical behavior example. Confirm † schemas in the Event Data Dictionary before use. Check join/group truncation and the 1,000-row output cap; narrow or chunk the window if reached.

## Triage / next pivots

- Resolve event `ContextProcessId` to ProcessRollup2 `TargetProcessId` on the same `aid`. Inspect parent/child processes, DNS/network connections and file writes by that process; review host logons ±1h. For process hits, use `TargetProcessId` directly.

## Notes / limitations

- Pivot NetworkConnectIP4 on the process key for TCP 443. VLESS/REALITY needs configuration/network inspection. mirror.yandex.ru and yastatic.net are legitimate camouflage targets, not malicious domain IOCs. Config.json deletion is a pivot requiring FileDeleteInfo† verification. Zero hits may reflect absent collection. Joins can miss starts outside the window and truncate subquery results; memory-only behavior can escape file/module telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
