# Find certutil and BITS tool downloads

| Field | Value |
|---|---|
| Hunt ID | `CTI-20261112-citrus-02` |
| Category | Windows (`hunts/windows/`) |
| Date added | 2026-11-12 |
| Report / topic | Securelist — Citrus Ransomware: VLESS for traffic, Sn00py for encryption, and LLMs lending a hand |
| Source | [Citrus Ransomware: VLESS for traffic, Sn00py for encryption, and LLMs lending a hand](https://securelist.com/citrus-ransomware/121879/) (Securelist, 2026-11-11) · **CVE:** n/a |
| MITRE ATT&CK | T1105 Ingress Tool Transfer; T1197 BITS Jobs (analyst-mapped) |
| CVE | — |
| Type | Behavioral |
| Platform / data source | Platform: Win · Data sources: `#event_simpleName=ProcessRollup2`; policy/sensor dependencies noted inline. |
| Recommended window | 24h initially; widen to 7d |
| Query cost | low |
| Hit confidence | medium for triage; low for campaign attribution |

## Description

If Citrus delivered tools using the documented utilities, we expect certutil or BITS download command lines.

## Query

```cql
// =====================================================================
// HUNT-ID   : CTI-20261112-citrus-02
// TITLE     : Find certutil and BITS tool downloads
// HYPOTHESIS: If Citrus delivered tools using the documented utilities, we expect certutil or BITS download command lines.
// ATT&CK    : T1105 Ingress Tool Transfer; T1197 BITS Jobs
// SOURCE    : https://securelist.com/citrus-ransomware/121879/
// AUTHOR    : krlplm
// =====================================================================
// Scope sensor events before content filters.
#event_simpleName=ProcessRollup2 event_platform=Win
// Behavioral utility names, not report IOCs.
| in(field=FileName, values=["certutil.exe","bitsadmin.exe","powershell.exe","pwsh.exe"], ignoreCase=true)
// Guide-derived download syntax; article screenshot commands are not available as text.
| case {
    FileName=/^certutil\.exe$/i CommandLine=/(-urlcache|-verifyctl)/i CommandLine=/https?:\/\//i | method := "certutil";
    FileName=/^bitsadmin\.exe$/i CommandLine=/\/(transfer|addfile)\b/i | method := "BITS utility";
    FileName=/^(powershell|pwsh)\.exe$/i CommandLine=/Start-BitsTransfer/i | method := "PowerShell BITS";
    *;
  }
// Avoid unrelated utility invocations.
| method=*
// Present stable evidence columns; ComputerName may be absent, so retain aid.
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, TargetProcessId, method], limit=1000)
```

## Tuning / false positives

- Software deployment uses these utilities. Exclude only reviewed parent+image-path pairs after positive filters. Add exclusions only after positive filters, using reviewed parent+image path or `aid`; no blanket exclusions supplied.

## Validation

- Not tenant-tested. Run the event/platform scope alone over 1h, append `| fieldset()`, and confirm input fields and collection volume. Restore filters incrementally; check a known retained IOC or safe historical behavior example. Confirm † schemas in the Event Data Dictionary before use. Check join/group truncation and the 1,000-row output cap; narrow or chunk the window if reached.

## Triage / next pivots

- Resolve event `ContextProcessId` to ProcessRollup2 `TargetProcessId` on the same `aid`. Inspect parent/child processes, DNS/network connections and file writes by that process; review host logons ±1h. For process hits, use `TargetProcessId` directly.

## Notes / limitations

- Broad Layer C inference from source prose. Link downloads to Xray file hashes/execution before attributing Citrus; URLs here are command arguments, not assumed endpoint HTTP fields. Zero hits may reflect absent collection. Joins can miss starts outside the window and truncate subquery results; memory-only behavior can escape file/module telemetry.

---

Hunting lead, not a tuned detection. Validate in your Falcon tenant before alerting.
